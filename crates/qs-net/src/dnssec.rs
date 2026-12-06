//! DNSSEC algorithms and validation state for a domain's zone.
//!
//! Records are read twice: through the plain resolver, for the published keys
//! and DS records whatever their state, and through a validating resolver, for
//! whether the chain of trust holds. A path that does not validate, or a zone
//! signed only with algorithms this validator cannot check, is "not checked".

use clarypt_egress::dns::{Dns, DnsError, DnsKey, Dnssec, Ds, validator_supports};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ZoneState {
    /// A chain of signatures from the root holds.
    Validated,
    /// Keys are published but the parent has no DS record.
    NoDs,
    /// No keys and no DS record.
    Unsigned,
    /// Validating resolvers reject the zone.
    Bogus {
        reason: String,
    },
    NotChecked {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyView {
    pub role: &'static str,
    pub key_tag: u16,
    pub algorithm: u8,
    pub algorithm_name: &'static str,
    /// RSA modulus size.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bits: Option<u32>,
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DsView {
    pub key_tag: u16,
    pub algorithm: u8,
    pub algorithm_name: &'static str,
    pub digest_type: u8,
    pub digest_name: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnssecPosture {
    pub domain: String,
    pub zone: Option<String>,
    #[serde(flatten)]
    pub state: ZoneState,
    pub keys: Vec<KeyView>,
    pub ds: Vec<DsView>,
    pub errors: Vec<String>,
}

impl DnssecPosture {
    /// Whether any evidence was read.
    pub fn assessed(&self) -> bool {
        !matches!(self.state, ZoneState::NotChecked { .. }) || !self.keys.is_empty() || !self.ds.is_empty()
    }
}

/// IANA DNS Security Algorithm Numbers.
pub fn algorithm_name(n: u8) -> &'static str {
    match n {
        1 => "RSAMD5",
        3 => "DSA",
        5 => "RSASHA1",
        6 => "DSA-NSEC3-SHA1",
        7 => "RSASHA1-NSEC3-SHA1",
        8 => "RSASHA256",
        10 => "RSASHA512",
        12 => "ECC-GOST",
        13 => "ECDSAP256SHA256",
        14 => "ECDSAP384SHA384",
        15 => "ED25519",
        16 => "ED448",
        17 => "SM2SM3",
        23 => "ECC-GOST12",
        _ => "unassigned",
    }
}

/// Algorithms that must no longer sign zones: MD5, DSA, SHA-1 and GOST R 34.10-2001.
pub fn algorithm_retired(n: u8) -> bool {
    matches!(n, 1 | 3 | 5 | 6 | 7 | 12)
}

fn is_rsa(n: u8) -> bool {
    matches!(n, 1 | 5 | 7 | 8 | 10)
}

/// Every assigned signing algorithm today is RSA, DSA or elliptic curve.
fn quantum_vulnerable(n: u8) -> bool {
    matches!(n, 1 | 3 | 5..=8 | 10 | 12..=17 | 23)
}

pub fn digest_name(n: u8) -> &'static str {
    match n {
        1 => "SHA-1",
        2 => "SHA-256",
        3 => "GOST R 34.11-94",
        4 => "SHA-384",
        _ => "unassigned",
    }
}

pub fn digest_retired(n: u8) -> bool {
    matches!(n, 1 | 3)
}

/// RSA modulus bits from an RFC 3110 public key: exponent length (one byte, or
/// zero then two bytes), exponent, modulus.
pub fn rsa_bits(key: &[u8]) -> Option<u32> {
    let (exp_len, rest) = match key.split_first()? {
        (0, rest) => {
            let (hi, rest) = rest.split_first()?;
            let (lo, rest) = rest.split_first()?;
            (usize::from(*hi) << 8 | usize::from(*lo), rest)
        }
        (n, rest) => (usize::from(*n), rest),
    };
    if exp_len == 0 {
        return None;
    }
    let modulus = rest.get(exp_len..)?;
    let skip = modulus.iter().take_while(|b| **b == 0).count();
    let modulus = &modulus[skip..];
    let first = *modulus.first()?;
    let len = u32::try_from(modulus.len()).ok()?;
    Some((len - 1) * 8 + (8 - first.leading_zeros()))
}

fn key_view(k: &DnsKey) -> KeyView {
    KeyView {
        role: if k.is_ksk() { "KSK" } else { "ZSK" },
        key_tag: k.key_tag,
        algorithm: k.algorithm,
        algorithm_name: algorithm_name(k.algorithm),
        bits: is_rsa(k.algorithm).then(|| rsa_bits(&k.public_key)).flatten(),
        revoked: k.is_revoked(),
    }
}

fn ds_view(d: &Ds) -> DsView {
    DsView {
        key_tag: d.key_tag,
        algorithm: d.algorithm,
        algorithm_name: algorithm_name(d.algorithm),
        digest_type: d.digest_type,
        digest_name: digest_name(d.digest_type),
    }
}

/// Keys in use: zone keys that are not revoked.
pub fn active_keys(p: &DnssecPosture) -> impl Iterator<Item = &KeyView> {
    p.keys.iter().filter(|k| !k.revoked)
}

pub fn retired_algorithm(k: &KeyView) -> bool {
    algorithm_retired(k.algorithm)
}

pub fn small_rsa(k: &KeyView) -> bool {
    k.bits.is_some_and(|b| b < 2048)
}

pub fn quantum_key(k: &KeyView) -> bool {
    quantum_vulnerable(k.algorithm)
}

/// Read the zone that holds `domain`.
pub async fn dnssec_posture(domain: &str) -> DnssecPosture {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let mut out = DnssecPosture {
        domain: domain.clone(),
        zone: None,
        state: ZoneState::NotChecked {
            reason: "the zone could not be read".to_owned(),
        },
        keys: Vec::new(),
        ds: Vec::new(),
        errors: Vec::new(),
    };
    let plain = match Dns::system() {
        Ok(d) => d,
        Err(e) => {
            out.errors.push(e.to_string());
            return out;
        }
    };
    let zone = match plain.zone_of(&domain).await {
        Ok(z) => z,
        Err(DnsError::NotFound) => {
            out.errors.push(format!("no zone holds {domain}"));
            return out;
        }
        Err(e) => {
            out.errors.push(e.to_string());
            return out;
        }
    };
    out.zone = Some(zone.clone());
    match plain.dnskey(&zone).await {
        Ok(c) => out.keys = c.records.iter().map(key_view).collect(),
        Err(DnsError::NotFound) => {}
        Err(e) => out.errors.push(format!("DNSKEY: {e}")),
    }
    match plain.ds(&zone).await {
        Ok(c) => out.ds = c.records.iter().map(ds_view).collect(),
        Err(DnsError::NotFound) => {}
        Err(e) => out.errors.push(format!("DS: {e}")),
    }
    // KSKs first.
    out.keys
        .sort_by(|a, b| (a.role, a.key_tag).cmp(&(b.role, b.key_tag)));
    out.state = validation_state(&zone, &out).await;
    out
}

async fn validation_state(zone: &str, p: &DnssecPosture) -> ZoneState {
    let not_checked = |reason: &str| ZoneState::NotChecked {
        reason: reason.to_owned(),
    };
    if !p.errors.is_empty() {
        return not_checked("the zone's records could not all be read");
    }
    let Ok(v) = Dns::validating() else {
        return not_checked("no validating resolver");
    };
    if !v.validates().await {
        return not_checked("the root zone does not validate on this network, so nothing can be proven");
    }
    // A zone signed only with algorithms this validator cannot check looks
    // insecure here, whatever its real state.
    let checkable = p.ds.iter().any(|d| validator_supports(d.algorithm))
        || (p.ds.is_empty() && p.keys.iter().all(|k| validator_supports(k.algorithm)));
    let unsupported = || {
        let names: Vec<&str> = p.ds.iter().map(|d| d.algorithm_name).collect();
        not_checked(&format!(
            "this validator cannot check algorithm {}",
            names.join(", ")
        ))
    };
    match v.dnskey(zone).await {
        Ok(c) => match c.dnssec {
            Dnssec::Secure => ZoneState::Validated,
            Dnssec::Insecure if !p.ds.is_empty() && !checkable => unsupported(),
            Dnssec::Insecure if !p.ds.is_empty() => ZoneState::Bogus {
                reason: "a DS record is published but the chain of trust does not reach the zone".to_owned(),
            },
            Dnssec::Insecure if p.keys.is_empty() => ZoneState::Unsigned,
            Dnssec::Insecure => ZoneState::NoDs,
            Dnssec::Bogus => ZoneState::Bogus {
                reason: "the zone's signatures do not verify".to_owned(),
            },
            Dnssec::Indeterminate => not_checked("the validator could not reach a result"),
        },
        Err(DnsError::NotFound) if p.ds.is_empty() => ZoneState::Unsigned,
        Err(DnsError::NotFound) => ZoneState::Bogus {
            reason: "the parent has a DS record but the zone publishes no DNSKEY".to_owned(),
        },
        Err(_) if !p.ds.is_empty() && !checkable => unsupported(),
        Err(DnsError::Failed(_)) if !p.ds.is_empty() => ZoneState::Bogus {
            reason: "validating resolvers reject the zone's keys".to_owned(),
        },
        Err(DnsError::Failed(e)) => not_checked(&format!("the validating lookup failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rfc3110(exp: &[u8], modulus_bits: usize) -> Vec<u8> {
        let mut k = vec![u8::try_from(exp.len()).unwrap_or(0)];
        k.extend_from_slice(exp);
        let mut m = vec![0xffu8; modulus_bits / 8];
        m[0] = 0xc3;
        k.extend(m);
        k
    }

    #[test]
    fn rsa_sizes_are_read_from_the_key() {
        assert_eq!(rsa_bits(&rfc3110(&[1, 0, 1], 2048)), Some(2048));
        assert_eq!(rsa_bits(&rfc3110(&[3], 1024)), Some(1024));
        // Long exponent form: zero, then a two-byte length.
        let mut long = vec![0, 0, 3, 1, 0, 1];
        long.extend(vec![0x80u8; 256]);
        assert_eq!(rsa_bits(&long), Some(2048));
        // A leading zero byte in the modulus does not count.
        let mut padded = vec![3, 1, 0, 1, 0];
        padded.extend(vec![0x40u8; 128]);
        assert_eq!(rsa_bits(&padded), Some(1023));
    }

    #[test]
    fn malformed_rsa_keys_give_no_size() {
        for k in [
            &[][..],
            &[0],
            &[0, 0],
            &[0, 0, 0, 1],
            &[5, 1, 0, 1],
            &[3, 1, 0, 1],
        ] {
            assert_eq!(rsa_bits(k), None, "{k:?}");
        }
    }

    #[test]
    fn retired_and_quantum_sets() {
        for n in [1, 3, 5, 6, 7, 12] {
            assert!(algorithm_retired(n), "{n}");
        }
        for n in [8, 10, 13, 14, 15, 16] {
            assert!(!algorithm_retired(n), "{n}");
            assert!(quantum_vulnerable(n), "{n}");
        }
        assert!(!quantum_vulnerable(200));
        assert!(digest_retired(1) && digest_retired(3) && !digest_retired(2) && !digest_retired(4));
    }
}
