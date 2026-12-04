//! DNS record lookups through the system resolver (the VPC resolver in AWS).
//!
//! Queries go only to the configured resolver. Addresses found here are not
//! connected to; anything that connects resolves again through the policy checks.

use std::net::IpAddr;

use hickory_resolver::TokioResolver;
use hickory_resolver::config::LookupIpStrategy;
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

#[derive(Debug, Clone)]
pub struct Dns(TokioResolver);

/// A trailing dot makes the name absolute, so no search domain is appended.
fn absolute(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.'))
}

fn bare(name: &impl std::fmt::Display) -> String {
    name.to_string().trim_end_matches('.').to_ascii_lowercase()
}

impl Dns {
    pub fn system() -> Result<Self, DnsError> {
        let mut builder = TokioResolver::builder_tokio().map_err(|e| DnsError::Failed(e.to_string()))?;
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        let resolver = builder.build().map_err(|e| DnsError::Failed(e.to_string()))?;
        Ok(Self(resolver))
    }

    async fn records(&self, name: &str, kind: RecordType) -> Result<Vec<RData>, DnsError> {
        let lookup = self.0.lookup(absolute(name).as_str(), kind).await.map_err(|e| {
            if e.is_no_records_found() || e.is_nx_domain() {
                DnsError::NotFound
            } else {
                DnsError::Failed(e.to_string())
            }
        })?;
        Ok(lookup.answers().iter().map(|r| r.data.clone()).collect())
    }

    /// A and AAAA addresses.
    pub async fn ips(&self, name: &str) -> Result<Vec<IpAddr>, DnsError> {
        let found = self.0.lookup_ip(absolute(name).as_str()).await.map_err(|e| {
            if e.is_no_records_found() || e.is_nx_domain() {
                DnsError::NotFound
            } else {
                DnsError::Failed(e.to_string())
            }
        })?;
        let mut ips: Vec<IpAddr> = found.iter().collect();
        ips.sort();
        ips.dedup();
        if ips.is_empty() {
            return Err(DnsError::NotFound);
        }
        Ok(ips)
    }

    /// MX records, most preferred first.
    pub async fn mx(&self, name: &str) -> Result<Vec<Mx>, DnsError> {
        let mut out: Vec<Mx> = self
            .records(name, RecordType::MX)
            .await?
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
        Ok(out)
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
