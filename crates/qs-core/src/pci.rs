//! The PCI DSS profile for the requirement 12.3.3 inventory: each protocol,
//! cipher suite, key exchange and certificate algorithm in use is rated
//! strong, weak or not allowed.
//!
//! PCI DSS v4.0.1 asks for strong cryptography (requirement 4.2.1): industry
//! tested algorithms with at least 112 bits of effective key strength. This
//! profile reads that as follows.
//!
//! - Not allowed: SSL, TLS 1.0 and TLS 1.1, SSH 1; export, anonymous, NULL,
//!   RC4, DES, 3DES, IDEA and MD5 suites; keys under 112 bits (RSA under 2048,
//!   elliptic curves under 224 bits); DSA; MD5 and SHA-1 signatures.
//! - Weak: still in use but on the way out: CBC suites, SHA-1 MACs, RSA key
//!   transport and static Diffie-Hellman (no forward secrecy).
//! - Strong: everything else the registries know.
//! - Not rated: a name the registries do not know, or a key size that was not
//!   recorded. It is never shown as strong.
//!
//! Quantum vulnerability is not a PCI rating. Reports show it on its own, for
//! the yearly review of industry trends that 12.3.3 also asks for.

use serde::Serialize;

use crate::algorithm::QuantumStatus;
use crate::ssh::{SshAlgorithm, SshKind};
use crate::suite::{CipherSuite, Mac};
use crate::tls::NamedGroup;

/// Changes whenever a rule below changes. Reports print it.
pub const PROFILE_VERSION: &str = "pci-dss-4.0.1/12.3.3/2026-12";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rating {
    /// Worst first, so a list sorts with the problems on top.
    NotAllowed,
    Weak,
    NotRated,
    Strong,
}

impl Rating {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAllowed => "not_allowed",
            Self::Weak => "weak",
            Self::NotRated => "not_rated",
            Self::Strong => "strong",
        }
    }
}

/// A protocol and version as the CBOM names them: `tls` with `1.0` to `1.3`,
/// `ssh` with `1.x` or `2.0`.
pub fn protocol(kind: &str, version: &str) -> Rating {
    let v = version.trim().trim_start_matches(['v', 'V']);
    match kind.to_ascii_lowercase().as_str() {
        "tls" | "dtls" => match v {
            "1.3" | "1.2" => Rating::Strong,
            "1.1" | "1.0" | "3.0" | "2.0" => Rating::NotAllowed,
            _ if v.to_ascii_lowercase().starts_with("ssl") => Rating::NotAllowed,
            _ => Rating::NotRated,
        },
        "ssl" => Rating::NotAllowed,
        "ssh" => match v {
            "2.0" | "2" => Rating::Strong,
            _ if v.starts_with('1') => Rating::NotAllowed,
            _ => Rating::NotRated,
        },
        _ => Rating::NotRated,
    }
}

/// A TLS cipher suite by its IANA name.
pub fn suite(name: &str) -> Rating {
    let Some(s) = CipherSuite::by_name(name) else {
        return Rating::NotRated;
    };
    if s.classically_broken() {
        return Rating::NotAllowed;
    }
    let no_forward_secrecy = s.kex.forward_secret() == Some(false);
    if s.cipher.is_cbc() || matches!(s.mac, Mac::Sha1) || no_forward_secrecy {
        return Rating::Weak;
    }
    Rating::Strong
}

/// A TLS key exchange: a named group (`x25519`, `X25519MLKEM768`) or, for
/// TLS 1.2, the method a suite names (`ECDHE`, `DHE`, `RSA-KEX`).
pub fn key_exchange(name: &str) -> Rating {
    if let Some(g) = NamedGroup::by_name(name) {
        return match g.status {
            QuantumStatus::ClassicallyBroken => Rating::NotAllowed,
            QuantumStatus::Unknown => Rating::NotRated,
            _ => Rating::Strong,
        };
    }
    match name.to_ascii_uppercase().as_str() {
        "ECDHE" => Rating::Strong,
        // The group size is not in the suite; a weak-parameters finding names it when seen.
        "DHE" => Rating::NotRated,
        "RSA-KEX" | "RSA" | "DH" | "ECDH" => Rating::Weak,
        _ => Rating::NotRated,
    }
}

/// An SSH algorithm of any kind, by its exact name.
pub fn ssh(name: &str) -> Rating {
    let found = [SshKind::Kex, SshKind::HostKey, SshKind::Cipher, SshKind::Mac]
        .into_iter()
        .find_map(|k| SshAlgorithm::by_name(k, name));
    let Some(a) = found else {
        return Rating::NotRated;
    };
    match a.status {
        QuantumStatus::ClassicallyBroken => Rating::NotAllowed,
        QuantumStatus::Unknown => Rating::NotRated,
        _ if a.kind == SshKind::Cipher && crate::ssh::is_legacy_mode(name) => Rating::Weak,
        _ if a.kind == SshKind::Mac && !mac_strong(name) => Rating::Weak,
        _ => Rating::Strong,
    }
}

/// SSH MACs from SHA-256 up, and 128-bit UMAC.
fn mac_strong(name: &str) -> bool {
    name.contains("sha2-") || name.starts_with("umac-128")
}

/// A certificate's public key: its algorithm name (`RSA-2048`, `ECDSA P-256`,
/// `Ed25519`, `ML-DSA-65`) and size in bits when recorded.
pub fn key(algorithm: &str, bits: Option<u64>) -> Rating {
    let lower = algorithm.to_ascii_lowercase();
    let digits = |s: &str| -> Option<u64> {
        let n: String = s
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(char::is_ascii_digit)
            .collect();
        n.parse().ok()
    };
    if lower.starts_with("ml-dsa")
        || lower.starts_with("slh-dsa")
        || lower.starts_with("ed25519")
        || lower.starts_with("ed448")
    {
        return Rating::Strong;
    }
    if lower.starts_with("rsa") {
        return match bits.or_else(|| digits(&lower)) {
            Some(n) if n >= 2048 => Rating::Strong,
            Some(_) => Rating::NotAllowed,
            None => Rating::NotRated,
        };
    }
    if lower.starts_with("dsa") {
        return Rating::NotAllowed;
    }
    if lower.starts_with("ec") {
        return match bits.or_else(|| digits(&lower)) {
            Some(n) if n >= 224 => Rating::Strong,
            Some(_) => Rating::NotAllowed,
            None => Rating::NotRated,
        };
    }
    Rating::NotRated
}

/// A certificate's signature algorithm (`sha256WithRSAEncryption`, `ecdsa-with-SHA384`).
pub fn signature(name: &str) -> Rating {
    let lower = name.to_ascii_lowercase().replace(['-', '_'], "");
    let dsa = lower.contains("dsawith") && !lower.contains("ecdsa");
    if dsa || ["md5", "md2", "sha1"].iter().any(|w| lower.contains(w)) {
        return Rating::NotAllowed;
    }
    let strong = [
        "sha256", "sha384", "sha512", "sha3", "ed25519", "ed448", "mldsa", "slhdsa", "rsapss",
    ];
    if strong.iter().any(|s| lower.contains(s)) {
        Rating::Strong
    } else {
        Rating::NotRated
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Rating::{NotAllowed, NotRated, Strong, Weak};

    #[test]
    fn early_tls_and_ssh_1_are_not_allowed() {
        assert_eq!(protocol("tls", "1.3"), Strong);
        assert_eq!(protocol("tls", "1.2"), Strong);
        assert_eq!(protocol("tls", "1.1"), NotAllowed);
        assert_eq!(protocol("tls", "1.0"), NotAllowed);
        assert_eq!(protocol("tls", "SSLv3"), NotAllowed);
        assert_eq!(protocol("ssh", "2.0"), Strong);
        assert_eq!(protocol("ssh", "1.5"), NotAllowed);
        assert_eq!(protocol("ike", "2"), NotRated);
    }

    #[test]
    fn suites_follow_the_registry() {
        assert_eq!(suite("TLS_AES_128_GCM_SHA256"), Strong);
        assert_eq!(suite("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"), Strong);
        assert_eq!(suite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"), Weak);
        assert_eq!(
            suite("TLS_RSA_WITH_AES_128_GCM_SHA256"),
            Weak,
            "no forward secrecy"
        );
        assert_eq!(suite("TLS_RSA_WITH_3DES_EDE_CBC_SHA"), NotAllowed);
        assert_eq!(suite("TLS_MADE_UP"), NotRated);
    }

    #[test]
    fn key_exchange_and_keys() {
        assert_eq!(key_exchange("x25519"), Strong);
        assert_eq!(key_exchange("X25519MLKEM768"), Strong);
        assert_eq!(key_exchange("secp192r1"), NotAllowed);
        assert_eq!(key_exchange("RSA-KEX"), Weak);
        assert_eq!(key_exchange("DHE"), NotRated);
        assert_eq!(key("RSA-2048", Some(2048)), Strong);
        assert_eq!(key("RSA-1024", Some(1024)), NotAllowed);
        assert_eq!(key("RSA", None), NotRated);
        assert_eq!(key("ECDSA P-256", Some(256)), Strong);
        assert_eq!(key("Ed25519", None), Strong);
        assert_eq!(key("DSA-1024", None), NotAllowed);
        assert_eq!(signature("sha256WithRSAEncryption"), Strong);
        assert_eq!(signature("sha1WithRSAEncryption"), NotAllowed);
        assert_eq!(signature("ecdsa-with-SHA256"), Strong);
        assert_eq!(signature("ecdsa-with-SHA1"), NotAllowed);
        assert_eq!(signature("md5WithRSAEncryption"), NotAllowed);
        assert_eq!(signature("something-else"), NotRated);
    }

    #[test]
    fn ssh_names() {
        assert_eq!(ssh("curve25519-sha256"), Strong);
        assert_eq!(ssh("diffie-hellman-group1-sha1"), NotAllowed);
        assert_eq!(ssh("ssh-rsa"), NotAllowed);
        assert_eq!(ssh("aes256-cbc"), Weak);
        assert_eq!(ssh("hmac-sha1"), Weak);
        assert_eq!(ssh("hmac-sha2-256-etm@openssh.com"), Strong);
        assert_eq!(
            ssh("aes128-ctr"),
            Strong,
            "AES-128 is 128 bits, above the PCI floor"
        );
        assert_eq!(ssh("made-up"), NotRated);
    }

    #[test]
    fn worst_sorts_first() {
        let mut v = vec![Strong, NotRated, NotAllowed, Weak];
        v.sort();
        assert_eq!(v, [NotAllowed, Weak, NotRated, Strong]);
    }
}
