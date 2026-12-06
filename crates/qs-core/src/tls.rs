//! TLS protocol versions and the named-group registry (IANA "TLS Supported Groups").

use serde::{Deserialize, Serialize};

use crate::algorithm::QuantumStatus;

/// Protocol versions on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TlsVersion {
    #[serde(rename = "SSLv3")]
    Ssl3,
    #[serde(rename = "TLSv1.0")]
    Tls10,
    #[serde(rename = "TLSv1.1")]
    Tls11,
    #[serde(rename = "TLSv1.2")]
    Tls12,
    #[serde(rename = "TLSv1.3")]
    Tls13,
}

impl TlsVersion {
    pub const fn wire(self) -> u16 {
        match self {
            Self::Ssl3 => 0x0300,
            Self::Tls10 => 0x0301,
            Self::Tls11 => 0x0302,
            Self::Tls12 => 0x0303,
            Self::Tls13 => 0x0304,
        }
    }

    pub const fn from_wire(v: u16) -> Option<Self> {
        match v {
            0x0300 => Some(Self::Ssl3),
            0x0301 => Some(Self::Tls10),
            0x0302 => Some(Self::Tls11),
            0x0303 => Some(Self::Tls12),
            0x0304 => Some(Self::Tls13),
            _ => None,
        }
    }

    /// SSLv3, TLS 1.0 and TLS 1.1 are deprecated (RFC 8996).
    pub const fn is_deprecated(self) -> bool {
        matches!(self, Self::Ssl3 | Self::Tls10 | Self::Tls11)
    }
}

/// A key-exchange group from the IANA registry, with its quantum status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "GroupCode")]
pub struct NamedGroup {
    pub code: u16,
    pub name: crate::TableName,
    pub status: QuantumStatus,
    /// Pre-standard draft code point. Reported separately from standard hybrids.
    pub draft: bool,
}

/// A stored group is read back by its code from the registry.
#[derive(Deserialize)]
struct GroupCode {
    code: u16,
}

impl TryFrom<GroupCode> for NamedGroup {
    type Error = String;

    fn try_from(c: GroupCode) -> Result<Self, String> {
        Self::by_code(c.code)
            .copied()
            .ok_or_else(|| format!("unknown group 0x{:04x}", c.code))
    }
}

/// A group name read back from a stored report, as the registry spells it.
pub fn group_name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<&'static str, D::Error> {
    let name = String::deserialize(d)?;
    Ok(NamedGroup::by_name(&name).map_or("unknown", |g| g.name))
}

const fn g(code: u16, name: &'static str, status: QuantumStatus, draft: bool) -> NamedGroup {
    NamedGroup {
        code,
        name,
        status,
        draft,
    }
}

use QuantumStatus::{ClassicallyBroken as Broken, Hybrid, QuantumResistant as Pq, QuantumVulnerable as Vuln};

/// Groups the scanner probes. Order is the probe order.
pub const GROUPS: &[NamedGroup] = &[
    g(0x11EC, "X25519MLKEM768", Hybrid, false),
    g(0x11EB, "SecP256r1MLKEM768", Hybrid, false),
    g(0x11ED, "SecP384r1MLKEM1024", Hybrid, false),
    g(0x0200, "MLKEM512", Pq, false),
    g(0x0201, "MLKEM768", Pq, false),
    g(0x0202, "MLKEM1024", Pq, false),
    g(0x6399, "X25519Kyber768Draft00", Hybrid, true),
    g(0x639A, "SecP256r1Kyber768Draft00", Hybrid, true),
    g(0x001D, "x25519", Vuln, false),
    g(0x001E, "x448", Vuln, false),
    g(0x0017, "secp256r1", Vuln, false),
    g(0x0018, "secp384r1", Vuln, false),
    g(0x0019, "secp521r1", Vuln, false),
    g(0x0100, "ffdhe2048", Vuln, false),
    g(0x0101, "ffdhe3072", Vuln, false),
    g(0x0102, "ffdhe4096", Vuln, false),
    g(0x0103, "ffdhe6144", Vuln, false),
    g(0x0104, "ffdhe8192", Vuln, false),
    g(0x0015, "secp224r1", Broken, false),
    g(0x0013, "secp192r1", Broken, false),
];

impl NamedGroup {
    pub fn by_code(code: u16) -> Option<&'static NamedGroup> {
        GROUPS.iter().find(|g| g.code == code)
    }

    pub fn by_name(name: &str) -> Option<&'static NamedGroup> {
        GROUPS.iter().find(|g| g.name.eq_ignore_ascii_case(name))
    }

    /// Protects session keys against harvest-now-decrypt-later.
    pub const fn is_post_quantum(&self) -> bool {
        matches!(
            self.status,
            QuantumStatus::Hybrid | QuantumStatus::QuantumResistant
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_code_points_match_iana() {
        assert_eq!(
            NamedGroup::by_name("X25519MLKEM768").map(|g| g.code),
            Some(0x11EC)
        );
        assert_eq!(
            NamedGroup::by_name("SecP256r1MLKEM768").map(|g| g.code),
            Some(0x11EB)
        );
        assert_eq!(
            NamedGroup::by_name("SecP384r1MLKEM1024").map(|g| g.code),
            Some(0x11ED)
        );
    }

    #[test]
    fn draft_kyber_is_marked_draft() {
        let g = NamedGroup::by_code(0x6399);
        assert!(g.is_some_and(|g| g.draft && g.is_post_quantum()));
    }

    #[test]
    fn classical_groups_are_not_post_quantum() {
        for name in ["x25519", "secp256r1", "ffdhe2048"] {
            assert!(
                NamedGroup::by_name(name).is_some_and(|g| !g.is_post_quantum()),
                "{name}"
            );
        }
    }

    #[test]
    fn codes_are_unique() {
        let mut codes: Vec<u16> = GROUPS.iter().map(|g| g.code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), GROUPS.len());
    }

    #[test]
    fn version_wire_round_trip() {
        for v in [
            TlsVersion::Ssl3,
            TlsVersion::Tls10,
            TlsVersion::Tls11,
            TlsVersion::Tls12,
            TlsVersion::Tls13,
        ] {
            assert_eq!(TlsVersion::from_wire(v.wire()), Some(v));
        }
        assert!(TlsVersion::Tls11.is_deprecated());
        assert!(!TlsVersion::Tls12.is_deprecated());
    }
}
