//! Algorithm registry types.
//!
//! `Primitive` mirrors the CycloneDX 1.6 `cryptoProperties.algorithmProperties.primitive`
//! enumeration so CBOM export is a direct mapping.

use serde::{Deserialize, Serialize};

/// CycloneDX cryptographic primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Primitive {
    Drbg,
    Mac,
    BlockCipher,
    StreamCipher,
    Signature,
    Hash,
    Pke,
    Xof,
    Kdf,
    KeyAgree,
    Kem,
    Ae,
    Combiner,
    Other,
    Unknown,
}

/// How an algorithm stands against a cryptographically relevant quantum computer,
/// and against classical attack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantumStatus {
    /// Classically broken or deprecated today (RC4, MD5, SHA-1 signatures, DES).
    ClassicallyBroken,
    /// Broken by Shor's algorithm (RSA, DH, ECDH, ECDSA, EdDSA).
    QuantumVulnerable,
    /// Weakened by Grover's algorithm but acceptable at sufficient size (AES-128).
    QuantumWeakened,
    /// Combines a classical and a post-quantum component (X25519MLKEM768).
    Hybrid,
    /// Standardised post-quantum or symmetric at adequate strength.
    QuantumResistant,
    /// Not in the registry. Shown as untested, never as a pass.
    Unknown,
}

impl QuantumStatus {
    /// Whether this status requires action before the policy deadline.
    pub const fn needs_migration(self) -> bool {
        matches!(self, Self::ClassicallyBroken | Self::QuantumVulnerable)
    }
}

/// A registry entry. The full registry lives in the knowledge base; this type
/// is what engines and scoring consume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Algorithm {
    /// Canonical name, e.g. `RSA-2048`, `ML-KEM-768`.
    pub name: String,
    pub primitive: Primitive,
    /// Classical security level in bits, where defined.
    pub classical_bits: Option<u16>,
    pub status: QuantumStatus,
    /// Object identifier, where one is assigned.
    pub oid: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitive_serialises_as_cyclonedx_value() {
        let json = serde_json::to_string(&Primitive::KeyAgree).ok();
        assert_eq!(json.as_deref(), Some("\"key-agree\""));
        let json = serde_json::to_string(&Primitive::BlockCipher).ok();
        assert_eq!(json.as_deref(), Some("\"block-cipher\""));
    }

    #[test]
    fn only_broken_and_vulnerable_need_migration() {
        assert!(QuantumStatus::ClassicallyBroken.needs_migration());
        assert!(QuantumStatus::QuantumVulnerable.needs_migration());
        assert!(!QuantumStatus::Hybrid.needs_migration());
        assert!(!QuantumStatus::QuantumResistant.needs_migration());
        assert!(!QuantumStatus::Unknown.needs_migration());
    }
}
