//! Certificate trust, checked apart from capture.
//!
//! Capture records whatever chain the server sent. This module then asks a named
//! trust store whether that chain is valid for the name that was scanned, at the
//! time of the scan. A chain the verifier cannot judge (for example an ML-DSA
//! signature it does not implement) is reported as unsupported, never as untrusted.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, Error, RootCertStore};
use serde::{Deserialize, Serialize};

/// The store every result names. Kept in step with `Cargo.lock` by a test.
pub const MOZILLA_STORE: &str = "Mozilla CA (webpki-roots 1.0.12)";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustOutcome {
    /// Chains to the store, valid now, valid for the name.
    Trusted,
    /// Does not chain to the store: a private CA, a self-signed certificate or a
    /// missing intermediate.
    UnknownIssuer,
    Expired,
    NotYetValid,
    /// Valid chain, but not for the name that was scanned.
    NameMismatch,
    /// A signature in the chain does not verify.
    BadSignature,
    /// Not issued for TLS servers.
    WrongPurpose,
    /// The verifier does not implement an algorithm in the chain. Untested, not untrusted.
    UnsupportedAlgorithm,
    /// The chain could not be parsed or was rejected for another reason.
    Invalid,
    /// No chain was captured, so nothing was checked.
    NotChecked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustResult {
    #[serde(deserialize_with = "store_name")]
    pub store: clarypt_core::TableName,
    pub outcome: TrustOutcome,
    /// The name the chain was checked for.
    pub name: Option<String>,
    /// The verifier's own message when the outcome is not `Trusted`.
    pub detail: Option<String>,
}

fn mozilla() -> &'static Arc<WebPkiServerVerifier> {
    static VERIFIER: OnceLock<Arc<WebPkiServerVerifier>> = OnceLock::new();
    VERIFIER.get_or_init(|| {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        verifier(roots).unwrap_or_else(|e| unreachable!("the bundled root store is valid: {e}"))
    })
}

fn verifier(roots: RootCertStore) -> Result<Arc<WebPkiServerVerifier>, rustls::client::VerifierBuilderError> {
    WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
}

/// Check `chain` (leaf first, as the server sent it) against the Mozilla store for
/// `name` (a DNS name or an IP address) at `now` (Unix seconds).
pub fn validate(chain: &[Vec<u8>], name: &str, now: u64) -> TrustResult {
    check(mozilla(), MOZILLA_STORE, chain, name, now)
}

/// The store named when a chain is checked against a DANE-TA certificate.
pub const DANE_TA_STORE: &str = "DANE-TA certificate from DNS";

/// A store named in a report from another build, such as an older agent.
pub const OTHER_STORE: &str = "Another trust store";

/// A store name read back from a stored report.
fn store_name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<&'static str, D::Error> {
    let name = String::deserialize(d)?;
    Ok([MOZILLA_STORE, DANE_TA_STORE]
        .into_iter()
        .find(|s| *s == name)
        .unwrap_or(OTHER_STORE))
}

/// Check `chain` for `name` at `now` against `anchor` (DER) alone, as DANE-TA does.
pub fn validate_with_anchor(chain: &[Vec<u8>], anchor: &[u8], name: &str, now: u64) -> TrustResult {
    let mut roots = RootCertStore::empty();
    let verifier = roots
        .add(CertificateDer::from(anchor.to_vec()))
        .ok()
        .and_then(|()| verifier(roots).ok());
    match verifier {
        Some(v) => check(&v, DANE_TA_STORE, chain, name, now),
        None => TrustResult {
            store: DANE_TA_STORE,
            outcome: TrustOutcome::Invalid,
            name: Some(name.to_owned()),
            detail: Some("the matched certificate cannot be used as a trust anchor".to_owned()),
        },
    }
}

fn check(
    verifier: &WebPkiServerVerifier,
    store: &'static str,
    chain: &[Vec<u8>],
    name: &str,
    now: u64,
) -> TrustResult {
    let result = |outcome, detail: Option<String>| TrustResult {
        store,
        outcome,
        name: Some(name.to_owned()),
        detail,
    };
    let Some((leaf, rest)) = chain.split_first() else {
        return TrustResult {
            store,
            outcome: TrustOutcome::NotChecked,
            name: None,
            detail: None,
        };
    };
    let Ok(server_name) = ServerName::try_from(name.to_owned()) else {
        return result(
            TrustOutcome::Invalid,
            Some(format!("{name:?} is not a DNS name or IP address")),
        );
    };
    let leaf = CertificateDer::from(leaf.as_slice());
    let intermediates: Vec<CertificateDer<'_>> =
        rest.iter().map(|c| CertificateDer::from(c.as_slice())).collect();
    let at = UnixTime::since_unix_epoch(Duration::from_secs(now));
    match verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], at) {
        Ok(_) => result(TrustOutcome::Trusted, None),
        Err(e) => {
            let detail = e.to_string();
            let mut outcome = outcome_of(&e);
            // A self-signed certificate made as a CA (the OpenSSL default) fails the
            // end-entity check before path building. It is still a certificate the
            // store does not vouch for.
            if outcome == TrustOutcome::Invalid
                && detail.contains("CaUsedAsEndEntity")
                && crate::cert::summarise(&leaf).is_ok_and(|c| c.self_issued)
            {
                outcome = TrustOutcome::UnknownIssuer;
            }
            result(outcome, Some(detail))
        }
    }
}

// The unit variants are deprecated in favour of the `Context` ones; older code paths
// may still produce them.
#[allow(deprecated)]
fn outcome_of(e: &Error) -> TrustOutcome {
    use CertificateError as C;
    match e {
        Error::InvalidCertificate(c) => match c {
            C::UnknownIssuer => TrustOutcome::UnknownIssuer,
            C::Expired | C::ExpiredContext { .. } => TrustOutcome::Expired,
            C::NotValidYet | C::NotValidYetContext { .. } => TrustOutcome::NotYetValid,
            C::NotValidForName | C::NotValidForNameContext { .. } => TrustOutcome::NameMismatch,
            C::BadSignature => TrustOutcome::BadSignature,
            C::InvalidPurpose | C::InvalidPurposeContext { .. } => TrustOutcome::WrongPurpose,
            C::UnsupportedSignatureAlgorithm | C::UnsupportedSignatureAlgorithmContext { .. } => {
                TrustOutcome::UnsupportedAlgorithm
            }
            _ => TrustOutcome::Invalid,
        },
        _ => TrustOutcome::Invalid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
    use time::OffsetDateTime;

    const NOW: u64 = 1_800_000_000; // 2027-01-15

    struct Ca {
        cert: rcgen::Certificate,
        params: CertificateParams,
        key: KeyPair,
    }

    fn ca(name: &str) -> Ca {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|e| panic!("{e}"));
        p.distinguished_name.push(DnType::CommonName, name);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.not_before = at(NOW - 86_400 * 365);
        p.not_after = at(NOW + 86_400 * 365);
        let key = KeyPair::generate().unwrap_or_else(|e| panic!("{e}"));
        let cert = p.self_signed(&key).unwrap_or_else(|e| panic!("{e}"));
        Ca { cert, params: p, key }
    }

    fn at(secs: u64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(i64::try_from(secs).unwrap_or(0))
            .unwrap_or_else(|e| panic!("{e}"))
    }

    fn leaf(ca: &Ca, names: &[&str], from: u64, to: u64) -> Vec<u8> {
        let mut p = CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
            .unwrap_or_else(|e| panic!("{e}"));
        p.not_before = at(from);
        p.not_after = at(to);
        p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate().unwrap_or_else(|e| panic!("{e}"));
        let issuer = rcgen::Issuer::from_params(&ca.params, &ca.key);
        p.signed_by(&key, &issuer)
            .unwrap_or_else(|e| panic!("{e}"))
            .der()
            .to_vec()
    }

    fn store(ca: &Ca) -> Arc<WebPkiServerVerifier> {
        let mut roots = RootCertStore::empty();
        roots.add(ca.cert.der().clone()).unwrap_or_else(|e| panic!("{e}"));
        verifier(roots).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn outcomes() {
        let root = ca("Test Root");
        let v = store(&root);
        let ok = leaf(&root, &["www.example.test"], NOW - 100, NOW + 86_400);
        let t = |chain: &[Vec<u8>], name: &str| check(&v, "test", chain, name, NOW).outcome;

        assert_eq!(
            t(std::slice::from_ref(&ok), "www.example.test"),
            TrustOutcome::Trusted
        );
        assert_eq!(
            t(std::slice::from_ref(&ok), "other.example.test"),
            TrustOutcome::NameMismatch
        );
        let old = leaf(&root, &["www.example.test"], NOW - 86_400 * 30, NOW - 86_400);
        assert_eq!(t(&[old], "www.example.test"), TrustOutcome::Expired);
        let early = leaf(&root, &["www.example.test"], NOW + 86_400, NOW + 86_400 * 30);
        assert_eq!(t(&[early], "www.example.test"), TrustOutcome::NotYetValid);
        let stranger = ca("Private CA");
        let private = leaf(&stranger, &["www.example.test"], NOW - 100, NOW + 86_400);
        assert_eq!(t(&[private], "www.example.test"), TrustOutcome::UnknownIssuer);
        let ip = leaf(&root, &["192.0.2.7"], NOW - 100, NOW + 86_400);
        assert_eq!(t(&[ip], "192.0.2.7"), TrustOutcome::Trusted);
        assert_eq!(t(&[], "www.example.test"), TrustOutcome::NotChecked);
        assert_eq!(t(&[vec![0x30, 0x00]], "www.example.test"), TrustOutcome::Invalid);
        // Self-signed and marked as a CA, as `openssl req -x509` makes by default.
        let mut own =
            CertificateParams::new(vec!["www.example.test".to_owned()]).unwrap_or_else(|e| panic!("{e}"));
        own.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        own.not_before = at(NOW - 100);
        own.not_after = at(NOW + 86_400);
        let key = KeyPair::generate().unwrap_or_else(|e| panic!("{e}"));
        let own = own
            .self_signed(&key)
            .unwrap_or_else(|e| panic!("{e}"))
            .der()
            .to_vec();
        assert_eq!(t(&[own], "www.example.test"), TrustOutcome::UnknownIssuer);
        let mut tampered = ok;
        if let Some(b) = tampered.last_mut() {
            *b ^= 1;
        }
        assert_eq!(t(&[tampered], "www.example.test"), TrustOutcome::BadSignature);
    }

    #[test]
    fn the_mozilla_store_is_named_and_used() {
        let root = ca("Test Root");
        let ok = leaf(&root, &["www.example.test"], NOW - 100, NOW + 86_400);
        let r = validate(&[ok], "www.example.test", NOW);
        assert_eq!((r.store, r.outcome), (MOZILLA_STORE, TrustOutcome::UnknownIssuer));
        assert!(!webpki_roots::TLS_SERVER_ROOTS.is_empty());
    }

    #[test]
    fn store_name_matches_the_locked_version() {
        let lock = include_str!("../../../Cargo.lock");
        let version = lock
            .split("[[package]]")
            .find(|p| p.contains("name = \"webpki-roots\""))
            .and_then(|p| p.lines().find_map(|l| l.strip_prefix("version = \"")))
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or_else(|| panic!("webpki-roots not in Cargo.lock"));
        assert!(
            MOZILLA_STORE.contains(&format!("webpki-roots {version})")),
            "update MOZILLA_STORE to {version}"
        );
    }
}
