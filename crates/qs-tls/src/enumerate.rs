//! Version and cipher suite enumeration.
//!
//! Each version is probed alone. Suites are found by offering everything,
//! removing the server's pick and asking again until the server refuses.
//! A second pass with the accepted list reversed shows whether the server or
//! the client order decides.
//!
//! TLS 1.3 probes send an empty key share, so the server answers with a
//! HelloRetryRequest that already names its suite; no key material is made.

use std::net::SocketAddr;
use std::time::Duration;

use clarypt_core::tls::GROUPS;
use clarypt_core::{CipherSuite, TlsVersion};
use clarypt_egress::{EgressError, Policy};
use serde::{Deserialize, Serialize};

use crate::client_hello::{ClientHelloSpec, DEFAULT_SIGNATURE_SCHEMES};
use crate::codec::DecodeError;
use crate::probe::{Limits, ProbeError, probe_with};
use crate::server_response::{Alert, LegacyFlight, ServerHello, ServerResponse};
use crate::ske::{ServerKeyExchange, parse_server_key_exchange};
use crate::starttls::{Starttls, StarttlsError};
use crate::suites;

/// Classical groups offered on TLS 1.2 and earlier, for ECDHE curves and RFC 7919 DHE.
pub const LEGACY_GROUPS: &[u16] = &[
    0x001D, 0x0017, 0x0018, 0x0019, 0x001E, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104,
];

/// Where one host is reached and how hard to push it.
#[derive(Debug, Clone)]
pub struct Target<'a> {
    pub policy: &'a Policy,
    pub host: &'a str,
    pub port: u16,
    /// SNI. `None` for IP-only targets.
    pub server_name: Option<String>,
    pub limits: Limits,
    /// Wait between connections so a scan stays polite.
    pub pause: Duration,
    /// Plaintext opening to run before TLS, for mail, directory and database ports.
    pub starttls: Option<Starttls>,
}

/// Why a server refused an offer. Every one of these means "not accepted".
/// Tagged `refusal`, not `kind`: it sits inside other `kind`-tagged answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "refusal", rename_all = "snake_case")]
pub enum Refusal {
    /// AWS load balancers send close_notify (0); most servers send handshake_failure (40)
    /// or protocol_version (70).
    Alert {
        description: u8,
    },
    Closed {
        received: usize,
    },
    NoAnswer,
    /// The answer was not TLS we can read, e.g. an SSLv2 or plaintext reply.
    Unparseable {
        reason: String,
    },
}

/// One exchange: the server either picked something or refused.
#[derive(Debug, Clone)]
pub enum Answer {
    Accepted {
        hello: ServerHello,
        legacy: Option<LegacyFlight>,
        /// The address that answered, for the evidence record.
        addr: SocketAddr,
    },
    Refused(Refusal),
}

/// Connection attempts per exchange. Busy or rate-limiting servers drop some
/// connects; a missed answer would otherwise hide a suite or version.
const ATTEMPTS: u32 = 3;

/// Run one exchange. Errors are only conditions that stop the whole scan of this
/// host, such as a policy block, a DNS failure or a connect that keeps failing.
pub async fn exchange(t: &Target<'_>, spec: &ClientHelloSpec) -> Result<Answer, ProbeError> {
    let mut attempt = 0;
    let result = loop {
        let result = probe_with(t.policy, t.host, t.port, t.starttls, spec, t.limits).await;
        if !t.pause.is_zero() {
            tokio::time::sleep(t.pause).await;
        }
        attempt += 1;
        let transient = matches!(
            result,
            Err(ProbeError::Io(_)
                | ProbeError::Egress(EgressError::Timeout | EgressError::Connect(_))
                | ProbeError::Starttls(StarttlsError::Closed | StarttlsError::Io(_)))
        );
        if !transient || attempt == ATTEMPTS {
            break result;
        }
        tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
    };
    Ok(match result {
        Ok(r) => match r.response {
            ServerResponse::Retry(hello) => Answer::Accepted {
                hello,
                legacy: None,
                addr: r.addr,
            },
            ServerResponse::Hello { hello, legacy } => Answer::Accepted {
                hello,
                legacy,
                addr: r.addr,
            },
            ServerResponse::Alert(Alert { description, .. }) => {
                Answer::Refused(Refusal::Alert { description })
            }
        },
        Err(ProbeError::Closed { received }) => Answer::Refused(Refusal::Closed { received }),
        Err(ProbeError::Timeout) => Answer::Refused(Refusal::NoAnswer),
        Err(ProbeError::Decode(e)) => Answer::Refused(Refusal::Unparseable {
            reason: e.to_string(),
        }),
        Err(e) => return Err(e),
    })
}

/// The offer used to test one version.
pub fn version_spec(version: TlsVersion, server_name: Option<String>, suites: Vec<u16>) -> ClientHelloSpec {
    let tls13 = version == TlsVersion::Tls13;
    ClientHelloSpec {
        versions: vec![version],
        cipher_suites: suites,
        groups: if tls13 {
            GROUPS.iter().map(|g| g.code).collect()
        } else {
            LEGACY_GROUPS.to_vec()
        },
        key_shares: Vec::new(),
        signature_schemes: DEFAULT_SIGNATURE_SCHEMES.to_vec(),
        server_name,
        alpn: Vec::new(),
    }
}

fn default_suites(version: TlsVersion) -> Vec<u16> {
    if version == TlsVersion::Tls13 {
        suites::TLS13.to_vec()
    } else {
        suites::legacy()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VersionSupport {
    Supported,
    Refused(Refusal),
    /// The server answered with a different version than the only one offered.
    /// For a lower version this means the offered one is not supported.
    AnsweredWith {
        wire: u16,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionResult {
    pub version: TlsVersion,
    pub support: VersionSupport,
    /// The address that answered, when one did.
    pub addr: Option<SocketAddr>,
}

/// Probe each version on its own, newest first.
pub async fn probe_versions(t: &Target<'_>) -> Result<Vec<VersionResult>, ProbeError> {
    let mut out = Vec::new();
    for version in [
        TlsVersion::Tls13,
        TlsVersion::Tls12,
        TlsVersion::Tls11,
        TlsVersion::Tls10,
        TlsVersion::Ssl3,
    ] {
        let spec = version_spec(version, t.server_name.clone(), default_suites(version));
        let mut answer = exchange(t, &spec).await?;
        if matches!(
            answer,
            Answer::Refused(Refusal::Closed { .. } | Refusal::NoAnswer)
        ) {
            // Confirm silence before recording a version as unsupported.
            answer = exchange(t, &spec).await?;
        }
        let addr = match &answer {
            Answer::Accepted { addr, .. } => Some(*addr),
            Answer::Refused(_) => None,
        };
        let support = match answer {
            Answer::Refused(r) => VersionSupport::Refused(r),
            Answer::Accepted { hello, .. } if hello.version == Some(version) => VersionSupport::Supported,
            Answer::Accepted { hello, .. } => VersionSupport::AnsweredWith {
                wire: hello.version.map_or(hello.legacy_version, TlsVersion::wire),
            },
        };
        out.push(VersionResult {
            version,
            support,
            addr,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preference {
    /// The server's order decides.
    Server,
    /// The client's order decides.
    Client,
    /// Only one suite, so order cannot be tested.
    Single,
    /// The reversed offer gave neither expected pick, e.g. a server that prefers
    /// ChaCha20 only when the client lists it first.
    Unclear,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptedSuite {
    pub code: u16,
    /// Key-exchange parameters for TLS 1.2 and earlier ECDHE, DHE and export RSA suites.
    pub key_exchange: Option<ServerKeyExchange>,
    /// Set when the server's ServerKeyExchange could not be read.
    pub key_exchange_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteScan {
    pub version: TlsVersion,
    /// In the order the server picked them.
    pub accepted: Vec<AcceptedSuite>,
    pub preference: Preference,
    /// The refusal that ended enumeration. `None` when every offered suite was accepted.
    pub stopped_by: Option<Refusal>,
    /// Each distinct DER chain seen on TLS 1.2 and earlier, leaf first. Servers with
    /// both RSA and ECDSA certificates show one chain per key type.
    #[serde(skip)]
    pub chains: Vec<Vec<Vec<u8>>>,
    /// The first CertificateRequest body seen on TLS 1.2 and earlier, when the
    /// server asked for a client certificate in its first flight.
    #[serde(skip)]
    pub certificate_request: Option<Vec<u8>>,
}

/// The server picked a suite that was not offered or answered with another version.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("protocol violation: {0}")]
pub struct Violation(pub &'static str);

#[derive(Debug, thiserror::Error)]
pub enum EnumerateError {
    #[error(transparent)]
    Probe(#[from] ProbeError),
    #[error(transparent)]
    Violation(#[from] Violation),
}

/// Find every suite `version` accepts, then test whose order wins.
pub async fn enumerate_suites(t: &Target<'_>, version: TlsVersion) -> Result<SuiteScan, EnumerateError> {
    let mut remaining = default_suites(version);
    let mut accepted: Vec<AcceptedSuite> = Vec::new();
    let mut chains: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut certificate_request: Option<Vec<u8>> = None;
    let mut confirmed = false;
    let stopped_by = loop {
        if remaining.is_empty() {
            break None;
        }
        let spec = version_spec(version, t.server_name.clone(), remaining.clone());
        match exchange(t, &spec).await? {
            // A close or silence can be a dropped connection rather than a refusal; ask once more.
            Answer::Refused(Refusal::Closed { .. } | Refusal::NoAnswer) if !confirmed => {
                confirmed = true;
                continue;
            }
            Answer::Refused(r) => break Some(r),
            Answer::Accepted { hello, legacy, .. } => {
                if hello.version != Some(version) {
                    return Err(Violation("answered with another version").into());
                }
                let code = hello.cipher_suite;
                let Some(pos) = remaining.iter().position(|c| *c == code) else {
                    return Err(Violation("picked a suite that was not offered").into());
                };
                remaining.remove(pos);
                let (key_exchange, key_exchange_error) = match (&legacy, CipherSuite::by_code(code)) {
                    (Some(flight), Some(suite)) => match flight.server_key_exchange.as_deref() {
                        Some(body) => split(parse_server_key_exchange(body, suite, version)),
                        None => (None, None),
                    },
                    _ => (None, None),
                };
                if let Some(flight) = &legacy
                    && certificate_request.is_none()
                {
                    certificate_request.clone_from(&flight.certificate_request);
                }
                if let Some(flight) = legacy
                    && !flight.certificates.is_empty()
                    && !chains.contains(&flight.certificates)
                {
                    chains.push(flight.certificates);
                }
                accepted.push(AcceptedSuite {
                    code,
                    key_exchange,
                    key_exchange_error,
                });
            }
        }
    };

    let preference = match accepted.as_slice() {
        [] | [_] => Preference::Single,
        [first, .., last] => {
            let reversed: Vec<u16> = accepted.iter().rev().map(|a| a.code).collect();
            let spec = version_spec(version, t.server_name.clone(), reversed);
            match exchange(t, &spec).await? {
                Answer::Accepted { hello, .. } if hello.cipher_suite == first.code => Preference::Server,
                Answer::Accepted { hello, .. } if hello.cipher_suite == last.code => Preference::Client,
                _ => Preference::Unclear,
            }
        }
    };

    Ok(SuiteScan {
        version,
        accepted,
        preference,
        stopped_by,
        chains,
        certificate_request,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GroupOutcome {
    /// HelloRetryRequest naming this group: selected, not yet completed.
    Selected,
    /// HelloRetryRequest naming another group. Should not happen with one group
    /// offered; recorded as not selected.
    AskedFor {
        group: u16,
    },
    /// A full ServerHello despite the empty key share. Not a valid TLS 1.3 answer.
    Unexpected,
    Refused(Refusal),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupResult {
    pub group: u16,
    pub outcome: GroupOutcome,
}

/// Offer each TLS 1.3 group alone with an empty key share.
pub async fn probe_groups(t: &Target<'_>) -> Result<Vec<GroupResult>, ProbeError> {
    let mut out = Vec::with_capacity(GROUPS.len());
    for g in GROUPS {
        let spec = ClientHelloSpec::group_probe(g.code, t.server_name.clone());
        let outcome = match exchange(t, &spec).await? {
            Answer::Refused(r) => GroupOutcome::Refused(r),
            Answer::Accepted { hello, .. } if !hello.retry => GroupOutcome::Unexpected,
            Answer::Accepted { hello, .. } => match hello.key_share_group {
                Some(code) if code == g.code => GroupOutcome::Selected,
                Some(code) => GroupOutcome::AskedFor { group: code },
                None => GroupOutcome::Unexpected,
            },
        };
        out.push(GroupResult {
            group: g.code,
            outcome,
        });
    }
    Ok(out)
}

fn split(r: Result<Option<ServerKeyExchange>, DecodeError>) -> (Option<ServerKeyExchange>, Option<String>) {
    match r {
        Ok(v) => (v, None),
        Err(e) => (None, Some(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_specs_offer_only_that_version() -> Result<(), crate::client_hello::BuildError> {
        let spec = version_spec(
            TlsVersion::Tls10,
            Some("example.com".into()),
            default_suites(TlsVersion::Tls10),
        );
        assert_eq!(spec.versions, vec![TlsVersion::Tls10]);
        assert!(spec.cipher_suites.iter().all(|c| !suites::TLS13.contains(c)));
        let hello = spec.build(&[0; 32], &[0; 32])?;
        // legacy_version in the ClientHello body is TLS 1.0.
        assert_eq!(&hello[9..11], &[0x03, 0x01]);

        let spec = version_spec(TlsVersion::Tls13, None, default_suites(TlsVersion::Tls13));
        assert!(spec.key_shares.is_empty());
        assert_eq!(spec.groups.len(), GROUPS.len());
        Ok(())
    }

    #[test]
    fn every_offered_suite_is_in_the_registry() {
        for code in suites::legacy().iter().chain(suites::TLS13) {
            assert!(CipherSuite::by_code(*code).is_some(), "{code:#06x}");
        }
    }

    #[test]
    fn legacy_offer_fits_one_record() -> Result<(), crate::client_hello::BuildError> {
        let spec = version_spec(TlsVersion::Tls12, Some("a.example".into()), suites::legacy());
        assert!(spec.build(&[0; 32], &[0; 32])?.len() < 1024);
        Ok(())
    }
}
