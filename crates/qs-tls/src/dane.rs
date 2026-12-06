//! DANE for SMTP (RFC 6698, RFC 7672): does a presented chain match the TLSA records?
//!
//! Only DANE-TA (2) and DANE-EE (3) records count for SMTP; PKIX-TA (0) and
//! PKIX-EE (1) are unusable there (RFC 7672 §3.1.3). A DANE-EE match needs no
//! name or date check. A DANE-TA match counts only when the chain verifies to the
//! matched certificate for the mail host's name.
//!
//! Whether the TLSA records themselves are DNSSEC-validated is the caller's check:
//! unvalidated records prove nothing.

use clarypt_egress::dns::Tlsa;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::trust::{TrustOutcome, validate_with_anchor};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", content = "detail", rename_all = "snake_case")]
pub enum DaneMatch {
    /// A DANE-EE record matches the server's certificate or key.
    EndEntity,
    /// A DANE-TA record matches a CA certificate in the chain, and the chain
    /// verifies to it for the name.
    TrustAnchor,
    /// A DANE-TA record matches a certificate in the chain, but the chain does not
    /// verify to it for the name.
    TrustAnchorChainFails(String),
    /// Usable records exist and none matches.
    NoMatch,
    /// Every record uses a usage, selector or matching type SMTP cannot use.
    NoUsableRecords,
    /// No chain was captured.
    NotChecked,
}

impl DaneMatch {
    pub const fn matched(&self) -> bool {
        matches!(self, Self::EndEntity | Self::TrustAnchor)
    }
}

/// Whether SMTP can use this record.
pub fn usable(r: &Tlsa) -> bool {
    matches!(r.usage, 2 | 3) && matches!(r.selector, 0 | 1) && matches!(r.matching, 0..=2)
}

fn selected(der: &[u8], selector: u8) -> Option<Vec<u8>> {
    match selector {
        0 => Some(der.to_vec()),
        1 => X509Certificate::from_der(der)
            .ok()
            .map(|(_, c)| c.tbs_certificate.subject_pki.raw.to_vec()),
        _ => None,
    }
}

/// Whether `r` matches certificate `der`.
pub fn record_matches(r: &Tlsa, der: &[u8]) -> bool {
    let Some(data) = selected(der, r.selector) else {
        return false;
    };
    match r.matching {
        0 => data == r.data,
        1 => Sha256::digest(&data).as_slice() == r.data.as_slice(),
        2 => Sha512::digest(&data).as_slice() == r.data.as_slice(),
        _ => false,
    }
}

/// Check `chain` (leaf first, as sent) against `records` for `name` (the MX host) at `now`.
pub fn check(records: &[Tlsa], chain: &[Vec<u8>], name: &str, now: u64) -> DaneMatch {
    let usable: Vec<&Tlsa> = records.iter().filter(|r| usable(r)).collect();
    if usable.is_empty() {
        return DaneMatch::NoUsableRecords;
    }
    let Some(leaf) = chain.first() else {
        return DaneMatch::NotChecked;
    };
    if usable.iter().any(|r| r.usage == 3 && record_matches(r, leaf)) {
        return DaneMatch::EndEntity;
    }
    let mut failure = None;
    for anchor in &chain[1..] {
        if !usable.iter().any(|r| r.usage == 2 && record_matches(r, anchor)) {
            continue;
        }
        let result = validate_with_anchor(chain, anchor, name, now);
        if result.outcome == TrustOutcome::Trusted {
            return DaneMatch::TrustAnchor;
        }
        failure.get_or_insert_with(|| result.detail.unwrap_or_else(|| format!("{:?}", result.outcome)));
    }
    failure.map_or(DaneMatch::NoMatch, DaneMatch::TrustAnchorChainFails)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
    use time::OffsetDateTime;

    const NOW: u64 = 1_800_000_000;

    fn at(secs: u64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(i64::try_from(secs).unwrap_or(0))
            .unwrap_or_else(|e| panic!("{e}"))
    }

    /// A CA and a leaf for `name` signed by it: (leaf DER, CA DER).
    fn chain(name: &str) -> (Vec<u8>, Vec<u8>) {
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|e| panic!("{e}"));
        ca.distinguished_name.push(DnType::CommonName, "Mail CA");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        ca.not_before = at(NOW - 86_400);
        ca.not_after = at(NOW + 86_400);
        let ca_key = KeyPair::generate().unwrap_or_else(|e| panic!("{e}"));
        let ca_cert = ca.self_signed(&ca_key).unwrap_or_else(|e| panic!("{e}"));
        let mut leaf = CertificateParams::new(vec![name.to_owned()]).unwrap_or_else(|e| panic!("{e}"));
        leaf.not_before = at(NOW - 100);
        leaf.not_after = at(NOW + 3_600);
        leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate().unwrap_or_else(|e| panic!("{e}"));
        let issuer = rcgen::Issuer::from_params(&ca, &ca_key);
        let leaf = leaf.signed_by(&key, &issuer).unwrap_or_else(|e| panic!("{e}"));
        (leaf.der().to_vec(), ca_cert.der().to_vec())
    }

    fn tlsa(usage: u8, selector: u8, matching: u8, der: &[u8]) -> Tlsa {
        let data = selected(der, selector).unwrap_or_default();
        let data = match matching {
            1 => Sha256::digest(&data).to_vec(),
            2 => Sha512::digest(&data).to_vec(),
            _ => data,
        };
        Tlsa {
            usage,
            selector,
            matching,
            data,
        }
    }

    #[test]
    fn end_entity_matches_by_key_or_certificate() {
        let (leaf, ca) = chain("mx.example.test");
        let c = vec![leaf.clone(), ca];
        for (selector, matching) in [(1, 1), (0, 1), (1, 2), (0, 0)] {
            let r = tlsa(3, selector, matching, &leaf);
            // DANE-EE ignores names and dates.
            assert_eq!(
                check(&[r], &c, "other.example.test", NOW * 2),
                DaneMatch::EndEntity
            );
        }
        let other = chain("mx.example.test").0;
        assert_eq!(
            check(&[tlsa(3, 1, 1, &other)], &c, "mx.example.test", NOW),
            DaneMatch::NoMatch
        );
    }

    #[test]
    fn trust_anchor_needs_a_verifying_chain() {
        let (leaf, ca) = chain("mx.example.test");
        let c = vec![leaf, ca.clone()];
        let r = tlsa(2, 1, 1, &ca);
        assert_eq!(
            check(std::slice::from_ref(&r), &c, "mx.example.test", NOW),
            DaneMatch::TrustAnchor
        );
        assert!(matches!(
            check(std::slice::from_ref(&r), &c, "wrong.example.test", NOW),
            DaneMatch::TrustAnchorChainFails(_)
        ));
        assert!(matches!(
            check(&[r], &c, "mx.example.test", NOW + 86_400 * 10),
            DaneMatch::TrustAnchorChainFails(_)
        ));
        // A DANE-TA record naming the leaf is not a trust anchor match.
        assert_eq!(
            check(&[tlsa(2, 1, 1, &c[0])], &c, "mx.example.test", NOW),
            DaneMatch::NoMatch
        );
    }

    #[test]
    fn pkix_usages_are_unusable_for_smtp() {
        let (leaf, ca) = chain("mx.example.test");
        let c = vec![leaf.clone(), ca];
        let pkix = [tlsa(0, 1, 1, &c[1]), tlsa(1, 1, 1, &leaf), tlsa(3, 7, 1, &leaf)];
        assert_eq!(
            check(&pkix, &c, "mx.example.test", NOW),
            DaneMatch::NoUsableRecords
        );
        assert_eq!(
            check(&[tlsa(3, 1, 1, &leaf)], &[], "mx.example.test", NOW),
            DaneMatch::NotChecked
        );
    }
}
