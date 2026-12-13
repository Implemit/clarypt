//! Offline scan and code bundles for air-gapped environments.
//!
//! A bundle carries a SHA-256 checksum of its contents and an Ed25519
//! signature over that checksum and the bundle's name, time and kind. The
//! checksum catches a file that was cut short or changed by accident. The
//! signature shows which key made the bundle: a server that trusts the
//! public key can tell the bundle came from that machine and was not changed.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::finding::Severity;

/// Prefix of a public key in its text form.
pub const PUBLIC_KEY_PREFIX: &str = "clarypt-ed25519:";
/// Prefix of a private key file's contents.
pub const PRIVATE_KEY_PREFIX: &str = "clarypt-ed25519-private:";
/// Domain tag that starts every signed message, so a bundle signature
/// cannot be reused for anything else.
const SIGNING_CONTEXT: &[u8] = b"clarypt-offline-bundle-v1\n";

/// Lowercase hex SHA-256 of `input`.
pub fn sha256_hex(input: &[u8]) -> String {
    use std::fmt::Write;
    Sha256::digest(input)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// A key file or public key that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfflineKeyError {
    /// The text does not start with the expected prefix.
    Prefix,
    /// The text after the prefix is not valid base64 of the right length.
    Encoding,
    /// The bytes are not a valid Ed25519 public key.
    Key,
}

impl fmt::Display for OfflineKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Prefix => "the key does not start with the expected Clarypt prefix",
            Self::Encoding => "the key is not valid base64 of the right length",
            Self::Key => "the key is not a valid Ed25519 public key",
        })
    }
}

impl std::error::Error for OfflineKeyError {}

fn decode_32(text: &str, prefix: &str) -> Result<[u8; 32], OfflineKeyError> {
    let body = text.trim().strip_prefix(prefix).ok_or(OfflineKeyError::Prefix)?;
    let bytes = STANDARD
        .decode(body.trim())
        .map_err(|_| OfflineKeyError::Encoding)?;
    bytes.try_into().map_err(|_| OfflineKeyError::Encoding)
}

/// A public key that checks offline bundle signatures.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OfflinePublicKey(VerifyingKey);

impl fmt::Debug for OfflinePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OfflinePublicKey").field(&self.key_id()).finish()
    }
}

impl OfflinePublicKey {
    /// Read `clarypt-ed25519:<base64>`.
    pub fn parse(text: &str) -> Result<Self, OfflineKeyError> {
        let bytes = decode_32(text, PUBLIC_KEY_PREFIX)?;
        VerifyingKey::from_bytes(&bytes)
            .map(Self)
            .map_err(|_| OfflineKeyError::Key)
    }

    /// The copyable text form: `clarypt-ed25519:<base64>`.
    pub fn to_text(&self) -> String {
        format!("{PUBLIC_KEY_PREFIX}{}", STANDARD.encode(self.0.to_bytes()))
    }

    /// Short key id: the first 16 hex characters of the SHA-256 of the raw
    /// public key. Bundles name their key by this id.
    pub fn key_id(&self) -> String {
        let mut id = sha256_hex(self.0.as_bytes());
        id.truncate(16);
        id
    }
}

/// A private key that signs offline bundles. Keep it on the machine that
/// makes the bundles.
#[derive(Clone)]
pub struct OfflineSigningKey(SigningKey);

impl fmt::Debug for OfflineSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OfflineSigningKey")
            .field(&self.public_key().key_id())
            .finish()
    }
}

impl OfflineSigningKey {
    /// Build a key from 32 random bytes.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// Read a private key file's contents: `clarypt-ed25519-private:<base64>`.
    pub fn parse(text: &str) -> Result<Self, OfflineKeyError> {
        decode_32(text, PRIVATE_KEY_PREFIX).map(|seed| Self::from_seed(&seed))
    }

    /// Text to write to the private key file.
    pub fn to_text(&self) -> String {
        format!("{PRIVATE_KEY_PREFIX}{}", STANDARD.encode(self.0.to_bytes()))
    }

    pub fn public_key(&self) -> OfflinePublicKey {
        OfflinePublicKey(self.0.verifying_key())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineAsset {
    pub identifier: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub service: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineFinding {
    pub asset: String,
    pub control: String,
    pub severity: Severity,
    pub title: String,
    #[serde(default)]
    pub items: Vec<String>,
    #[serde(default)]
    pub fix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineBundle {
    pub version: u32,
    pub generated_at: String,
    pub source_kind: String,
    pub bundle_name: String,
    pub payload_sha256: String,
    /// Key id of the key that signed the bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key_id: Option<String>,
    /// Base64 Ed25519 signature over [`OfflineBundle::signed_message`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default)]
    pub assets: Vec<OfflineAsset>,
    #[serde(default)]
    pub findings: Vec<OfflineFinding>,
}

#[derive(Serialize)]
struct CanonicalPayload<'a> {
    source_kind: &'a str,
    assets: &'a [OfflineAsset],
    findings: &'a [OfflineFinding],
}

#[derive(Serialize)]
struct SignedHeader<'a> {
    version: u32,
    generated_at: &'a str,
    source_kind: &'a str,
    bundle_name: &'a str,
    payload_sha256: &'a str,
}

impl OfflineBundle {
    /// SHA-256 over `source_kind`, `assets` and `findings`.
    pub fn canonical_digest(&self) -> Result<String, serde_json::Error> {
        let bytes = serde_json::to_vec(&CanonicalPayload {
            source_kind: &self.source_kind,
            assets: &self.assets,
            findings: &self.findings,
        })?;
        Ok(sha256_hex(&bytes))
    }

    /// Build an unsigned bundle with its checksum. Call [`OfflineBundle::sign`]
    /// before writing it out.
    pub fn build(
        generated_at: impl Into<String>,
        source_kind: impl Into<String>,
        bundle_name: impl Into<String>,
        assets: Vec<OfflineAsset>,
        findings: Vec<OfflineFinding>,
    ) -> Result<Self, serde_json::Error> {
        let mut bundle = Self {
            version: 1,
            generated_at: generated_at.into(),
            source_kind: source_kind.into(),
            bundle_name: bundle_name.into(),
            payload_sha256: String::new(),
            signing_key_id: None,
            signature: None,
            assets,
            findings,
        };
        bundle.payload_sha256 = bundle.canonical_digest()?;
        Ok(bundle)
    }

    /// The version is known and the checksum matches: the bundle was not cut
    /// short or changed by accident. On its own it does not prove who made it.
    pub fn verify_digest(&self) -> bool {
        self.version == 1
            && self
                .canonical_digest()
                .is_ok_and(|d| d.eq_ignore_ascii_case(self.payload_sha256.trim()))
    }

    /// The exact bytes the signature covers: a domain tag, then JSON of the
    /// version, time, kind, name and payload checksum. The checksum binds
    /// the assets and findings.
    pub fn signed_message(&self) -> Result<Vec<u8>, serde_json::Error> {
        let digest = self.payload_sha256.trim().to_ascii_lowercase();
        let header = serde_json::to_vec(&SignedHeader {
            version: self.version,
            generated_at: &self.generated_at,
            source_kind: &self.source_kind,
            bundle_name: &self.bundle_name,
            payload_sha256: &digest,
        })?;
        let mut msg = Vec::with_capacity(SIGNING_CONTEXT.len() + header.len());
        msg.extend_from_slice(SIGNING_CONTEXT);
        msg.extend_from_slice(&header);
        Ok(msg)
    }

    /// Sign the bundle and record the key id and signature.
    pub fn sign(&mut self, key: &OfflineSigningKey) -> Result<(), serde_json::Error> {
        self.payload_sha256 = self.canonical_digest()?;
        let sig = key.0.sign(&self.signed_message()?);
        self.signing_key_id = Some(key.public_key().key_id());
        self.signature = Some(STANDARD.encode(sig.to_bytes()));
        Ok(())
    }

    /// The checksum matches, the bundle names `key`, and the signature is a
    /// valid signature by `key` over [`OfflineBundle::signed_message`].
    pub fn verify_signature(&self, key: &OfflinePublicKey) -> bool {
        if !self.verify_digest() {
            return false;
        }
        if self.signing_key_id.as_deref().map(str::trim) != Some(key.key_id().as_str()) {
            return false;
        }
        let Some(sig) = self
            .signature
            .as_deref()
            .and_then(|s| STANDARD.decode(s.trim()).ok())
            .and_then(|b| <[u8; 64]>::try_from(b).ok())
        else {
            return false;
        };
        let Ok(msg) = self.signed_message() else {
            return false;
        };
        key.0.verify_strict(&msg, &Signature::from_bytes(&sig)).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn detects_a_changed_offline_bundle() -> Result<(), Box<dyn std::error::Error>> {
        let mut bundle = OfflineBundle::build(
            "2026-12-11T00:00:00Z",
            "scan",
            "airgap-edge",
            vec![OfflineAsset {
                identifier: "api.internal.local".into(),
                kind: Some("hostname".into()),
                port: Some(443),
                service: Some("Payments".into()),
            }],
            vec![OfflineFinding {
                asset: "api.internal.local".into(),
                control: "tls.kex.no-pq".into(),
                severity: Severity::Medium,
                title: "No PQ key exchange".into(),
                items: vec!["x25519".into()],
                fix: "Enable X25519MLKEM768".into(),
            }],
        )?;
        assert!(bundle.verify_digest());

        bundle.findings[0].severity = Severity::Low;
        assert!(!bundle.verify_digest());
        Ok(())
    }

    fn sample() -> Result<OfflineBundle, serde_json::Error> {
        OfflineBundle::build(
            "2026-12-11T00:00:00Z",
            "scan",
            "airgap-edge",
            vec![OfflineAsset {
                identifier: "api.internal.local".into(),
                kind: Some("hostname".into()),
                port: Some(443),
                service: None,
            }],
            vec![OfflineFinding {
                asset: "api.internal.local".into(),
                control: "tls.kex.no-pq".into(),
                severity: Severity::Medium,
                title: "No PQ key exchange".into(),
                items: vec!["x25519".into()],
                fix: "Enable X25519MLKEM768".into(),
            }],
        )
    }

    #[test]
    fn signed_bundle_verifies_and_survives_json() -> Result<(), Box<dyn std::error::Error>> {
        let key = OfflineSigningKey::from_seed(&[7; 32]);
        let mut bundle = sample()?;
        assert!(!bundle.verify_signature(&key.public_key()));
        bundle.sign(&key)?;
        assert!(bundle.verify_signature(&key.public_key()));
        assert_eq!(
            bundle.signing_key_id.as_deref(),
            Some(key.public_key().key_id().as_str())
        );

        let text = serde_json::to_string_pretty(&bundle)?;
        let back: OfflineBundle = serde_json::from_str(&text)?;
        assert!(back.verify_signature(&key.public_key()));
        Ok(())
    }

    #[test]
    fn signature_catches_changes_and_other_keys() -> Result<(), Box<dyn std::error::Error>> {
        let key = OfflineSigningKey::from_seed(&[7; 32]);
        let other = OfflineSigningKey::from_seed(&[9; 32]);
        let mut bundle = sample()?;
        bundle.sign(&key)?;

        assert!(!bundle.verify_signature(&other.public_key()));

        // A changed finding with a recomputed checksum still fails.
        let mut changed = bundle.clone();
        changed.findings[0].severity = Severity::Low;
        changed.payload_sha256 = changed.canonical_digest()?;
        assert!(!changed.verify_signature(&key.public_key()));

        let mut renamed = bundle.clone();
        renamed.bundle_name = "other".into();
        assert!(!renamed.verify_signature(&key.public_key()));

        // Re-signed with another key but still naming the first key id.
        let mut swapped = bundle.clone();
        swapped.sign(&other)?;
        swapped.signing_key_id = bundle.signing_key_id.clone();
        assert!(!swapped.verify_signature(&key.public_key()));

        let mut unsigned = bundle;
        unsigned.signature = None;
        assert!(!unsigned.verify_signature(&key.public_key()));
        Ok(())
    }

    #[test]
    fn keys_round_trip_as_text() -> Result<(), Box<dyn std::error::Error>> {
        let key = OfflineSigningKey::from_seed(&[3; 32]);
        let again = OfflineSigningKey::parse(&key.to_text())?;
        assert_eq!(again.public_key(), key.public_key());

        let public = key.public_key().to_text();
        assert!(public.starts_with(PUBLIC_KEY_PREFIX));
        assert_eq!(OfflinePublicKey::parse(&public)?, key.public_key());
        assert_eq!(key.public_key().key_id().len(), 16);

        assert_eq!(
            OfflinePublicKey::parse("ssh-ed25519 AAAA"),
            Err(OfflineKeyError::Prefix)
        );
        assert_eq!(
            OfflinePublicKey::parse("clarypt-ed25519:AAAA"),
            Err(OfflineKeyError::Encoding)
        );
        assert!(!format!("{key:?}").contains(&key.to_text()));
        Ok(())
    }
}
