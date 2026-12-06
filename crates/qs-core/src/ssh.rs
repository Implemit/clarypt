//! SSH algorithm names (IANA "Secure Shell (SSH) Protocol Parameters" plus
//! OpenSSH extensions), with their quantum status.
//!
//! Names are matched exactly. A name not listed here is `Unknown`, which the
//! product shows as untested, never as a pass.

use serde::{Deserialize, Serialize};

use crate::algorithm::QuantumStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshKind {
    Kex,
    HostKey,
    Cipher,
    Mac,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "SshName")]
pub struct SshAlgorithm {
    pub name: crate::TableName,
    pub kind: SshKind,
    pub status: QuantumStatus,
    /// Uses a primitive outside the NIST standards (sntrup761) or a name that exists
    /// only in a draft. Reported beside standard ones so policy profiles can treat it apart.
    pub pre_standard: bool,
}

use QuantumStatus::{
    ClassicallyBroken as Broken, Hybrid, QuantumResistant as Pq, QuantumVulnerable as Vuln,
    QuantumWeakened as Weak,
};
use SshKind::{Cipher, HostKey, Kex, Mac};

const fn a(name: &'static str, kind: SshKind, status: QuantumStatus) -> SshAlgorithm {
    SshAlgorithm {
        name,
        kind,
        status,
        pre_standard: false,
    }
}

const fn d(name: &'static str, kind: SshKind, status: QuantumStatus) -> SshAlgorithm {
    SshAlgorithm {
        pre_standard: true,
        ..a(name, kind, status)
    }
}

#[rustfmt::skip]
pub const SSH_ALGORITHMS: &[SshAlgorithm] = &[
    // Post-quantum hybrid key exchange
    a("mlkem768x25519-sha256", Kex, Hybrid),
    d("mlkem768nistp256-sha256", Kex, Hybrid),
    d("mlkem1024nistp384-sha384", Kex, Hybrid),
    d("sntrup761x25519-sha512", Kex, Hybrid),
    d("sntrup761x25519-sha512@openssh.com", Kex, Hybrid),
    // Classical key exchange
    a("curve25519-sha256", Kex, Vuln),
    a("curve25519-sha256@libssh.org", Kex, Vuln),
    a("curve448-sha512", Kex, Vuln),
    a("ecdh-sha2-nistp256", Kex, Vuln),
    a("ecdh-sha2-nistp384", Kex, Vuln),
    a("ecdh-sha2-nistp521", Kex, Vuln),
    a("diffie-hellman-group14-sha256", Kex, Vuln),
    a("diffie-hellman-group15-sha512", Kex, Vuln),
    a("diffie-hellman-group16-sha512", Kex, Vuln),
    a("diffie-hellman-group17-sha512", Kex, Vuln),
    a("diffie-hellman-group18-sha512", Kex, Vuln),
    a("diffie-hellman-group-exchange-sha256", Kex, Vuln),
    // SHA-1 or 1024-bit groups
    a("diffie-hellman-group1-sha1", Kex, Broken),
    a("diffie-hellman-group14-sha1", Kex, Broken),
    a("diffie-hellman-group-exchange-sha1", Kex, Broken),
    // Host keys
    a("ssh-ed25519", HostKey, Vuln),
    a("ssh-ed25519-cert-v01@openssh.com", HostKey, Vuln),
    a("ssh-ed448", HostKey, Vuln),
    a("ecdsa-sha2-nistp256", HostKey, Vuln),
    a("ecdsa-sha2-nistp384", HostKey, Vuln),
    a("ecdsa-sha2-nistp521", HostKey, Vuln),
    a("ecdsa-sha2-nistp256-cert-v01@openssh.com", HostKey, Vuln),
    a("ecdsa-sha2-nistp384-cert-v01@openssh.com", HostKey, Vuln),
    a("ecdsa-sha2-nistp521-cert-v01@openssh.com", HostKey, Vuln),
    a("sk-ssh-ed25519@openssh.com", HostKey, Vuln),
    a("sk-ecdsa-sha2-nistp256@openssh.com", HostKey, Vuln),
    a("rsa-sha2-256", HostKey, Vuln),
    a("rsa-sha2-512", HostKey, Vuln),
    a("rsa-sha2-256-cert-v01@openssh.com", HostKey, Vuln),
    a("rsa-sha2-512-cert-v01@openssh.com", HostKey, Vuln),
    // SHA-1 signatures and DSA
    a("ssh-rsa", HostKey, Broken),
    a("ssh-rsa-cert-v01@openssh.com", HostKey, Broken),
    a("ssh-dss", HostKey, Broken),
    a("ssh-dss-cert-v01@openssh.com", HostKey, Broken),
    // Ciphers
    a("chacha20-poly1305@openssh.com", Cipher, Pq),
    a("aes256-gcm@openssh.com", Cipher, Pq),
    a("aes128-gcm@openssh.com", Cipher, Weak),
    a("aes256-ctr", Cipher, Pq),
    a("aes192-ctr", Cipher, Pq),
    a("aes128-ctr", Cipher, Weak),
    a("aes256-cbc", Cipher, Pq),
    a("aes192-cbc", Cipher, Pq),
    a("aes128-cbc", Cipher, Weak),
    a("rijndael-cbc@lysator.liu.se", Cipher, Pq),
    a("3des-cbc", Cipher, Broken),
    a("blowfish-cbc", Cipher, Broken),
    a("cast128-cbc", Cipher, Broken),
    a("arcfour", Cipher, Broken),
    a("arcfour128", Cipher, Broken),
    a("arcfour256", Cipher, Broken),
    a("none", Cipher, Broken),
    // MACs
    a("hmac-sha2-256-etm@openssh.com", Mac, Pq),
    a("hmac-sha2-512-etm@openssh.com", Mac, Pq),
    a("umac-128-etm@openssh.com", Mac, Pq),
    a("hmac-sha2-256", Mac, Pq),
    a("hmac-sha2-512", Mac, Pq),
    a("umac-128@openssh.com", Mac, Pq),
    a("hmac-sha1-etm@openssh.com", Mac, Weak),
    a("hmac-sha1", Mac, Weak),
    a("umac-64-etm@openssh.com", Mac, Weak),
    a("umac-64@openssh.com", Mac, Weak),
    a("hmac-sha1-96", Mac, Weak),
    // MD5 is deprecated everywhere; SHA-1 HMACs above are legacy but not broken.
    a("hmac-md5", Mac, Broken),
    a("hmac-md5-96", Mac, Broken),
    a("hmac-md5-etm@openssh.com", Mac, Broken),
    a("hmac-ripemd160", Mac, Weak),
];

/// Names in the KEX list that signal extensions, not key exchange methods.
pub const KEX_PSEUDO: &[&str] = &[
    "ext-info-s",
    "ext-info-c",
    "kex-strict-s-v00@openssh.com",
    "kex-strict-c-v00@openssh.com",
];

/// A stored algorithm is read back by kind and name from the registry.
#[derive(Deserialize)]
struct SshName {
    kind: SshKind,
    name: String,
}

impl TryFrom<SshName> for SshAlgorithm {
    type Error = String;

    fn try_from(n: SshName) -> Result<Self, String> {
        Self::by_name(n.kind, &n.name)
            .copied()
            .ok_or_else(|| format!("unknown SSH algorithm {}", n.name))
    }
}

impl SshAlgorithm {
    pub fn by_name(kind: SshKind, name: &str) -> Option<&'static SshAlgorithm> {
        SSH_ALGORITHMS.iter().find(|a| a.kind == kind && a.name == name)
    }

    /// Status for a name, `Unknown` when not in the registry.
    pub fn status_of(kind: SshKind, name: &str) -> QuantumStatus {
        Self::by_name(kind, name).map_or(QuantumStatus::Unknown, |a| a.status)
    }
}

/// CBC modes and SHA-1-or-shorter MACs are legacy even when not broken.
pub fn is_legacy_mode(name: &str) -> bool {
    name.ends_with("-cbc") || name.ends_with("cbc@lysator.liu.se")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_per_kind() {
        for (i, x) in SSH_ALGORITHMS.iter().enumerate() {
            for y in &SSH_ALGORITHMS[i + 1..] {
                assert!(!(x.kind == y.kind && x.name == y.name), "{}", x.name);
            }
        }
    }

    #[test]
    fn pq_kex_is_hybrid() {
        assert_eq!(
            SshAlgorithm::status_of(SshKind::Kex, "mlkem768x25519-sha256"),
            Hybrid
        );
        assert_eq!(
            SshAlgorithm::status_of(SshKind::Kex, "sntrup761x25519-sha512@openssh.com"),
            Hybrid
        );
        assert!(
            SshAlgorithm::by_name(SshKind::Kex, "sntrup761x25519-sha512").is_some_and(|a| a.pre_standard)
        );
    }

    #[test]
    fn rsa_sha2_is_not_a_sha1_finding() {
        assert_eq!(SshAlgorithm::status_of(SshKind::HostKey, "rsa-sha2-512"), Vuln);
        assert_eq!(SshAlgorithm::status_of(SshKind::HostKey, "ssh-rsa"), Broken);
    }

    #[test]
    fn unknown_names_are_unknown() {
        assert_eq!(
            SshAlgorithm::status_of(SshKind::Kex, "made-up@example.com"),
            QuantumStatus::Unknown
        );
        assert!(KEX_PSEUDO.contains(&"kex-strict-s-v00@openssh.com"));
    }
}
