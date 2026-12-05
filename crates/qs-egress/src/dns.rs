//! DNS record lookups through the system resolver (the VPC resolver in AWS).
//!
//! Queries go only to the configured resolver. Addresses found here are not
//! connected to; anything that connects resolves again through the policy checks.
//!
//! A validating resolver ([`Dns::validating`]) checks DNSSEC itself from the root
//! trust anchor and reports, per answer, whether the chain of signatures holds.
//! A resolver that strips DNSSEC data cannot prove anything, so callers check
//! [`Dns::validates`] before treating "insecure" as a fact about the zone.
//!
//! Some resolvers (the AWS VPC resolver among them) pass signatures but drop the
//! NSEC/NSEC3 records that prove a zone is unsigned, so every answer from an
//! unsigned zone fails validation. [`Dns::validating_or_plain`] then takes the
//! answer from a plain lookup and marks it [`Dnssec::Indeterminate`]: the records
//! are read, and nothing is claimed about their signatures.

use std::net::IpAddr;

use hickory_resolver::TokioResolver;
use hickory_resolver::config::LookupIpStrategy;
use hickory_resolver::proto::dnssec::rdata::DNSSECRData;
use hickory_resolver::proto::dnssec::{Proof, PublicKey};
use hickory_resolver::proto::rr::{RData, RecordType};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum DnsError {
    /// The name exists with no records of the type asked for, or does not exist.
    #[error("no records")]
    NotFound,
    #[error("DNS lookup failed: {0}")]
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mx {
    pub preference: u16,
    /// Host name without the trailing dot. Empty for a null MX (RFC 7505).
    pub exchange: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    /// Host name without the trailing dot. Empty when the service is declared
    /// not offered (target ".").
    pub target: String,
}

/// What DNSSEC validation showed for an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dnssec {
    /// Signatures could not be checked (no validation, or data missing).
    Indeterminate,
    /// The zone should be signed but the signatures do not verify.
    Bogus,
    /// Proven unsigned: there is no chain of trust to this name.
    Insecure,
    /// A chain of signatures from the root trust anchor holds.
    Secure,
}

impl Dnssec {
    fn of(p: Proof) -> Self {
        match p {
            Proof::Secure => Self::Secure,
            Proof::Insecure => Self::Insecure,
            Proof::Bogus => Self::Bogus,
            Proof::Indeterminate => Self::Indeterminate,
        }
    }
}

/// Records with the weakest DNSSEC result among them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked<T> {
    pub records: Vec<T>,
    pub dnssec: Dnssec,
}

/// One TLSA record (RFC 6698).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlsa {
    /// 0 PKIX-TA, 1 PKIX-EE, 2 DANE-TA, 3 DANE-EE.
    pub usage: u8,
    /// 0 full certificate, 1 SubjectPublicKeyInfo.
    pub selector: u8,
    /// 0 exact, 1 SHA-256, 2 SHA-512.
    pub matching: u8,
    pub data: Vec<u8>,
}

/// One DNSKEY record (RFC 4034 §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsKey {
    pub flags: u16,
    /// IANA DNSSEC algorithm number.
    pub algorithm: u8,
    pub key_tag: u16,
    pub public_key: Vec<u8>,
}

impl DnsKey {
    /// Secure entry point bit: the key signing key the parent's DS points to.
    pub fn is_ksk(&self) -> bool {
        self.flags & 0x0001 != 0
    }

    pub fn is_revoked(&self) -> bool {
        self.flags & 0x0080 != 0
    }
}

/// One DS record at the parent (RFC 4034 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ds {
    pub key_tag: u16,
    pub algorithm: u8,
    /// 1 SHA-1, 2 SHA-256, 3 GOST R 34.11-94, 4 SHA-384.
    pub digest_type: u8,
}

/// DNSSEC algorithms this validator can check. A zone signed only with others
/// validates as insecure here, which proves nothing about the zone.
pub fn validator_supports(algorithm: u8) -> bool {
    matches!(algorithm, 5 | 7 | 8 | 10 | 13 | 14 | 15)
}

#[derive(Debug, Clone)]
pub struct Dns {
    resolver: TokioResolver,
    validating: bool,
    /// Asked when a validating lookup fails; its answers are never `Secure`.
    plain: Option<TokioResolver>,
}

/// A trailing dot makes the name absolute, so no search domain is appended.
fn absolute(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.'))
}

fn bare(name: &impl std::fmt::Display) -> String {
    name.to_string().trim_end_matches('.').to_ascii_lowercase()
}

impl Dns {
    pub fn system() -> Result<Self, DnsError> {
        Self::build(false)
    }

    /// A resolver that validates DNSSEC from the root trust anchor. Answers that
    /// fail validation come back as [`DnsError::Failed`].
    pub fn validating() -> Result<Self, DnsError> {
        Self::build(true)
    }

    /// As [`Dns::validating`], but an answer that fails validation is looked up
    /// again without it and comes back [`Dnssec::Indeterminate`].
    pub fn validating_or_plain() -> Result<Self, DnsError> {
        Ok(Self {
            plain: Some(Self::resolver(false)?),
            ..Self::build(true)?
        })
    }

    fn resolver(validate: bool) -> Result<TokioResolver, DnsError> {
        let mut builder = TokioResolver::builder_tokio().map_err(|e| DnsError::Failed(e.to_string()))?;
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        builder.options_mut().validate = validate;
        builder.build().map_err(|e| DnsError::Failed(e.to_string()))
    }

    fn build(validate: bool) -> Result<Self, DnsError> {
        Ok(Self {
            resolver: Self::resolver(validate)?,
            validating: validate,
            plain: None,
        })
    }

    /// Whether this resolver can prove anything: the root zone must validate as
    /// secure. A resolver that strips signatures fails this check.
    pub async fn validates(&self) -> bool {
        self.validating
            && self
                .checked(".", RecordType::SOA)
                .await
                .is_ok_and(|c| c.dnssec == Dnssec::Secure && !c.records.is_empty())
    }

    async fn checked(&self, name: &str, kind: RecordType) -> Result<Checked<RData>, DnsError> {
        let ask = |resolver: &TokioResolver| {
            let resolver = resolver.clone();
            let name = absolute(name);
            async move {
                resolver.lookup(name.as_str(), kind).await.map_err(|e| {
                    if e.is_no_records_found() || e.is_nx_domain() {
                        DnsError::NotFound
                    } else {
                        DnsError::Failed(e.to_string())
                    }
                })
            }
        };
        let (lookup, proven) = match (ask(&self.resolver).await, &self.plain) {
            (Err(DnsError::Failed(_)), Some(plain)) => (ask(plain).await?, false),
            (found, _) => (found?, true),
        };
        let answers: Vec<_> = lookup
            .answers()
            .iter()
            .filter(|r| r.record_type() == kind)
            .collect();
        let dnssec = if self.validating && proven {
            answers
                .iter()
                .map(|r| Dnssec::of(r.proof))
                .min()
                .unwrap_or(Dnssec::Indeterminate)
        } else {
            Dnssec::Indeterminate
        };
        Ok(Checked {
            records: answers.into_iter().map(|r| r.data.clone()).collect(),
            dnssec,
        })
    }

    async fn records(&self, name: &str, kind: RecordType) -> Result<Vec<RData>, DnsError> {
        Ok(self.checked(name, kind).await?.records)
    }

    /// A and AAAA addresses.
    pub async fn ips(&self, name: &str) -> Result<Vec<IpAddr>, DnsError> {
        let ask = |resolver: &TokioResolver| {
            let resolver = resolver.clone();
            let name = absolute(name);
            async move {
                resolver.lookup_ip(name.as_str()).await.map_err(|e| {
                    if e.is_no_records_found() || e.is_nx_domain() {
                        DnsError::NotFound
                    } else {
                        DnsError::Failed(e.to_string())
                    }
                })
            }
        };
        let found = match (ask(&self.resolver).await, &self.plain) {
            (Err(DnsError::Failed(_)), Some(plain)) => ask(plain).await?,
            (found, _) => found?,
        };
        let mut ips: Vec<IpAddr> = found.iter().collect();
        ips.sort();
        ips.dedup();
        if ips.is_empty() {
            return Err(DnsError::NotFound);
        }
        Ok(ips)
    }

    /// Addresses of both families with the weakest DNSSEC result of the two.
    /// A family with no records does not count against the other.
    pub async fn ips_checked(&self, name: &str) -> Result<Checked<IpAddr>, DnsError> {
        let mut records = Vec::new();
        let mut dnssec: Option<Dnssec> = None;
        for kind in [RecordType::A, RecordType::AAAA] {
            match self.checked(name, kind).await {
                Ok(c) => {
                    dnssec = Some(dnssec.map_or(c.dnssec, |d| d.min(c.dnssec)));
                    records.extend(c.records.into_iter().filter_map(|d| match d {
                        RData::A(a) => Some(IpAddr::V4(a.0)),
                        RData::AAAA(a) => Some(IpAddr::V6(a.0)),
                        _ => None,
                    }));
                }
                Err(DnsError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        if records.is_empty() {
            return Err(DnsError::NotFound);
        }
        records.sort();
        records.dedup();
        Ok(Checked {
            records,
            dnssec: dnssec.unwrap_or(Dnssec::Indeterminate),
        })
    }

    /// MX records, most preferred first.
    pub async fn mx(&self, name: &str) -> Result<Vec<Mx>, DnsError> {
        Ok(self.mx_checked(name).await?.records)
    }

    /// As [`Dns::mx`], with the DNSSEC result.
    pub async fn mx_checked(&self, name: &str) -> Result<Checked<Mx>, DnsError> {
        let found = self.checked(name, RecordType::MX).await?;
        let mut out: Vec<Mx> = found
            .records
            .into_iter()
            .filter_map(|d| match d {
                RData::MX(mx) => Some(Mx {
                    preference: mx.preference,
                    exchange: bare(&mx.exchange),
                }),
                _ => None,
            })
            .collect();
        out.sort_by(|a, b| (a.preference, &a.exchange).cmp(&(b.preference, &b.exchange)));
        out.dedup();
        Ok(Checked {
            records: out,
            dnssec: found.dnssec,
        })
    }

    /// TXT records, each with its character-strings joined (RFC 7208 §3.3).
    /// Bytes that are not UTF-8 are replaced.
    pub async fn txt(&self, name: &str) -> Result<Checked<String>, DnsError> {
        let found = self.checked(name, RecordType::TXT).await?;
        Ok(Checked {
            records: found
                .records
                .into_iter()
                .filter_map(|d| match d {
                    RData::TXT(t) => Some(
                        t.txt_data
                            .iter()
                            .map(|part| String::from_utf8_lossy(part))
                            .collect::<String>(),
                    ),
                    _ => None,
                })
                .collect(),
            dnssec: found.dnssec,
        })
    }

    /// TLSA records at `name`, e.g. `_25._tcp.mx.example.com`.
    pub async fn tlsa(&self, name: &str) -> Result<Checked<Tlsa>, DnsError> {
        let found = self.checked(name, RecordType::TLSA).await?;
        Ok(Checked {
            records: found
                .records
                .into_iter()
                .filter_map(|d| match d {
                    RData::TLSA(t) => Some(Tlsa {
                        usage: t.cert_usage.into(),
                        selector: t.selector.into(),
                        matching: t.matching.into(),
                        data: t.cert_data,
                    }),
                    _ => None,
                })
                .collect(),
            dnssec: found.dnssec,
        })
    }

    /// The zone a name belongs to: the closest enclosing name with its own SOA.
    pub async fn zone_of(&self, name: &str) -> Result<String, DnsError> {
        let name = bare(&name);
        let labels: Vec<&str> = name.split('.').filter(|l| !l.is_empty()).collect();
        for i in 0..labels.len() {
            let candidate = labels[i..].join(".");
            match self
                .resolver
                .lookup(absolute(&candidate).as_str(), RecordType::SOA)
                .await
            {
                Ok(l) => {
                    if l.answers()
                        .iter()
                        .any(|r| r.record_type() == RecordType::SOA && bare(&r.name) == candidate)
                    {
                        return Ok(candidate);
                    }
                }
                Err(e) if e.is_no_records_found() || e.is_nx_domain() => {}
                Err(e) => return Err(DnsError::Failed(e.to_string())),
            }
        }
        Err(DnsError::NotFound)
    }

    /// DNSKEY records at a zone apex.
    pub async fn dnskey(&self, zone: &str) -> Result<Checked<DnsKey>, DnsError> {
        let found = self.checked(zone, RecordType::DNSKEY).await?;
        Ok(Checked {
            records: found
                .records
                .into_iter()
                .filter_map(|d| match d {
                    RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(DnsKey {
                        flags: k.flags(),
                        algorithm: k.public_key().algorithm().into(),
                        key_tag: k.calculate_key_tag().unwrap_or(0),
                        public_key: k.public_key().public_bytes().to_vec(),
                    }),
                    _ => None,
                })
                .collect(),
            dnssec: found.dnssec,
        })
    }

    /// DS records for a zone, as its parent publishes them.
    pub async fn ds(&self, zone: &str) -> Result<Checked<Ds>, DnsError> {
        let found = self.checked(zone, RecordType::DS).await?;
        Ok(Checked {
            records: found
                .records
                .into_iter()
                .filter_map(|d| match d {
                    RData::DNSSEC(DNSSECRData::DS(d)) => Some(Ds {
                        key_tag: d.key_tag(),
                        algorithm: d.algorithm().into(),
                        digest_type: d.digest_type().into(),
                    }),
                    _ => None,
                })
                .collect(),
            dnssec: found.dnssec,
        })
    }

    /// SRV records, lowest priority first.
    pub async fn srv(&self, name: &str) -> Result<Vec<Srv>, DnsError> {
        let mut out: Vec<Srv> = self
            .records(name, RecordType::SRV)
            .await?
            .into_iter()
            .filter_map(|d| match d {
                RData::SRV(s) => Some(Srv {
                    priority: s.priority,
                    weight: s.weight,
                    port: s.port,
                    target: bare(&s.target),
                }),
                _ => None,
            })
            .collect();
        out.sort_by(|a, b| (a.priority, &a.target, a.port).cmp(&(b.priority, &b.target, b.port)));
        out.dedup();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_made_absolute_and_bare() {
        assert_eq!(absolute("example.com"), "example.com.");
        assert_eq!(absolute("example.com."), "example.com.");
        assert_eq!(bare(&"Mail.Example.COM."), "mail.example.com");
        assert_eq!(bare(&"."), "");
    }
}
