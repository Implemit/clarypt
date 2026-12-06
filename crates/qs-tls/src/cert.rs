//! Certificate facts the scanner reports: key type and size, signature
//! algorithm, names, validity and CT evidence.
//!
//! This is capture, not trust. Chain validation against a named trust store is
//! a separate step, so a self-signed or private-CA certificate is still read in
//! full here. Unknown algorithms are kept by OID with status `Unknown`, which
//! the product shows as untested, never as a pass.

use clarypt_core::QuantumStatus;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

const OID_SCT_LIST: &str = "1.3.6.1.4.1.11129.2.4.2";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyInfo {
    pub algorithm: String,
    pub oid: String,
    /// RSA and DSA modulus size, or the EC field size.
    pub bits: Option<usize>,
    pub status: QuantumStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub algorithm: String,
    pub oid: String,
    pub status: QuantumStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertSummary {
    /// SHA-256 of the DER, lowercase hex.
    pub sha256: String,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<String>,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    pub self_issued: bool,
    pub ca: bool,
    pub key: KeyInfo,
    pub signature: SignatureInfo,
    /// Embedded signed certificate timestamps.
    pub sct_count: usize,
}

/// SHA-256 of a DER certificate, lowercase hex.
pub fn fingerprint(der: &[u8]) -> String {
    hex(&Sha256::digest(der))
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CertError {
    #[error("certificate is not valid DER: {0}")]
    Der(String),
    #[error("trailing bytes after certificate")]
    Trailing,
}

/// Read one DER certificate.
pub fn summarise(der: &[u8]) -> Result<CertSummary, CertError> {
    let (rest, cert) = X509Certificate::from_der(der).map_err(|e| CertError::Der(e.to_string()))?;
    if !rest.is_empty() {
        return Err(CertError::Trailing);
    }

    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    let mut sct_count = 0;
    let mut ca = false;
    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => {
                for name in &san.general_names {
                    match name {
                        GeneralName::DNSName(d) => dns_names.push((*d).to_owned()),
                        GeneralName::IPAddress(ip) => ip_addresses.push(ip_string(ip)),
                        _ => {}
                    }
                }
            }
            ParsedExtension::BasicConstraints(bc) => ca = bc.ca,
            ParsedExtension::SCT(list) => sct_count = list.len(),
            _ if ext.oid.to_id_string() == OID_SCT_LIST => sct_count = sct_count.max(1),
            _ => {}
        }
    }

    let spki = cert.public_key();
    let key_oid = spki.algorithm.algorithm.to_id_string();
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string());
    let parsed_bits = match spki.parsed() {
        Ok(PublicKey::RSA(k)) => Some(k.key_size()),
        // DSA keys carry only y here; its length is close to the size of p.
        Ok(PublicKey::DSA(y)) => Some(crate::ske::bit_len(y)),
        _ => None,
    };
    let key = key_info(&key_oid, curve_oid.as_deref(), parsed_bits);
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let signature = signature_info(&sig_oid);

    Ok(CertSummary {
        sha256: fingerprint(der),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial: hex(cert.raw_serial()),
        dns_names,
        ip_addresses,
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        self_issued: cert.subject().as_raw() == cert.issuer().as_raw(),
        ca,
        key,
        signature,
        sct_count,
    })
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn ip_string(ip: &[u8]) -> String {
    match ip.len() {
        4 => std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string(),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(ip);
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => hex(ip),
    }
}

use QuantumStatus::{
    ClassicallyBroken as Broken, Hybrid, QuantumResistant as Pq, QuantumVulnerable as Vuln, Unknown,
};

fn key_info(oid: &str, curve: Option<&str>, bits: Option<usize>) -> KeyInfo {
    let (algorithm, bits, status): (String, Option<usize>, QuantumStatus) = match oid {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            let status = match bits {
                Some(b) if b >= 2048 => Vuln,
                Some(_) => Broken,
                None => Unknown,
            };
            (format!("RSA-{}", bits.unwrap_or(0)), bits, status)
        }
        "1.2.840.10045.2.1" => match curve {
            Some("1.2.840.10045.3.1.7") => ("ECDSA P-256".into(), Some(256), Vuln),
            Some("1.3.132.0.34") => ("ECDSA P-384".into(), Some(384), Vuln),
            Some("1.3.132.0.35") => ("ECDSA P-521".into(), Some(521), Vuln),
            Some("1.3.36.3.3.2.8.1.1.7") => ("ECDSA brainpoolP256r1".into(), Some(256), Vuln),
            Some("1.3.36.3.3.2.8.1.1.11") => ("ECDSA brainpoolP384r1".into(), Some(384), Vuln),
            Some("1.3.36.3.3.2.8.1.1.13") => ("ECDSA brainpoolP512r1".into(), Some(512), Vuln),
            Some("1.3.132.0.10") => ("ECDSA secp256k1".into(), Some(256), Vuln),
            Some("1.3.132.0.33") => ("ECDSA P-224".into(), Some(224), Broken),
            Some("1.2.840.10045.3.1.1") => ("ECDSA P-192".into(), Some(192), Broken),
            Some(other) => (format!("ECDSA curve {other}"), None, Unknown),
            None => ("ECDSA explicit curve".into(), None, Unknown),
        },
        "1.3.101.112" => ("Ed25519".into(), Some(256), Vuln),
        "1.3.101.113" => ("Ed448".into(), Some(448), Vuln),
        // DSA signing was withdrawn in FIPS 186-5.
        "1.2.840.10040.4.1" => (format!("DSA-{}", bits.unwrap_or(0)), bits, Broken),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44".into(), None, Pq),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65".into(), None, Pq),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87".into(), None, Pq),
        o if slh_dsa(o) => ("SLH-DSA".into(), None, Pq),
        o if composite(o).is_some() => (composite(o).unwrap_or_default(), None, Hybrid),
        "2.16.840.1.101.3.4.4.1" => ("ML-KEM-512".into(), None, Pq),
        "2.16.840.1.101.3.4.4.2" => ("ML-KEM-768".into(), None, Pq),
        "2.16.840.1.101.3.4.4.3" => ("ML-KEM-1024".into(), None, Pq),
        other => (format!("unknown {other}"), None, Unknown),
    };
    KeyInfo {
        algorithm,
        oid: oid.to_owned(),
        bits,
        status,
    }
}

/// Composite ML-DSA (RFC 10073). One OID names both the key and the signature:
/// an ML-DSA component and a traditional one, both of which must verify.
const COMPOSITE: [(u8, &str, &str); 18] = [
    (37, "ML-DSA-44", "RSA-2048 PSS"),
    (38, "ML-DSA-44", "RSA-2048 PKCS#1 v1.5"),
    (39, "ML-DSA-44", "Ed25519"),
    (40, "ML-DSA-44", "ECDSA P-256"),
    (41, "ML-DSA-65", "RSA-3072 PSS"),
    (42, "ML-DSA-65", "RSA-3072 PKCS#1 v1.5"),
    (43, "ML-DSA-65", "RSA-4096 PSS"),
    (44, "ML-DSA-65", "RSA-4096 PKCS#1 v1.5"),
    (45, "ML-DSA-65", "ECDSA P-256"),
    (46, "ML-DSA-65", "ECDSA P-384"),
    (47, "ML-DSA-65", "ECDSA brainpoolP256r1"),
    (48, "ML-DSA-65", "Ed25519"),
    (49, "ML-DSA-87", "ECDSA P-384"),
    (50, "ML-DSA-87", "ECDSA brainpoolP384r1"),
    (51, "ML-DSA-87", "Ed448"),
    (52, "ML-DSA-87", "RSA-3072 PSS"),
    (53, "ML-DSA-87", "RSA-4096 PSS"),
    (54, "ML-DSA-87", "ECDSA P-521"),
];

fn composite(oid: &str) -> Option<String> {
    let n: u8 = oid.strip_prefix("1.3.6.1.5.5.7.6.")?.parse().ok()?;
    COMPOSITE
        .iter()
        .find(|(id, _, _)| *id == n)
        .map(|(_, pq, classical)| format!("Composite {pq} + {classical}"))
}

fn slh_dsa(oid: &str) -> bool {
    oid.strip_prefix("2.16.840.1.101.3.4.3.")
        .and_then(|n| n.parse::<u8>().ok())
        .is_some_and(|n| (20..=31).contains(&n))
}

fn signature_info(oid: &str) -> SignatureInfo {
    let (name, status) = match oid {
        "1.2.840.113549.1.1.4" => ("md5WithRSAEncryption", Broken),
        "1.2.840.113549.1.1.5" => ("sha1WithRSAEncryption", Broken),
        "1.2.840.113549.1.1.14" => ("sha224WithRSAEncryption", Vuln),
        "1.2.840.113549.1.1.11" => ("sha256WithRSAEncryption", Vuln),
        "1.2.840.113549.1.1.12" => ("sha384WithRSAEncryption", Vuln),
        "1.2.840.113549.1.1.13" => ("sha512WithRSAEncryption", Vuln),
        "1.2.840.113549.1.1.10" => ("RSASSA-PSS", Vuln),
        "1.2.840.10045.4.1" => ("ecdsa-with-SHA1", Broken),
        "1.2.840.10045.4.3.1" => ("ecdsa-with-SHA224", Vuln),
        "1.2.840.10045.4.3.2" => ("ecdsa-with-SHA256", Vuln),
        "1.2.840.10045.4.3.3" => ("ecdsa-with-SHA384", Vuln),
        "1.2.840.10045.4.3.4" => ("ecdsa-with-SHA512", Vuln),
        "1.3.101.112" => ("Ed25519", Vuln),
        "1.3.101.113" => ("Ed448", Vuln),
        "1.2.840.10040.4.3" => ("dsa-with-SHA1", Broken),
        "2.16.840.1.101.3.4.3.2" => ("dsa-with-SHA256", Broken),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44", Pq),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65", Pq),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87", Pq),
        o if slh_dsa(o) => ("SLH-DSA", Pq),
        _ => ("unknown", Unknown),
    };
    if let Some(name) = composite(oid) {
        return SignatureInfo {
            algorithm: name,
            oid: oid.to_owned(),
            status: Hybrid,
        };
    }
    SignatureInfo {
        algorithm: name.to_owned(),
        oid: oid.to_owned(),
        status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_status_by_size_and_curve() {
        assert_eq!(key_info("1.2.840.113549.1.1.1", None, Some(1024)).status, Broken);
        assert_eq!(key_info("1.2.840.113549.1.1.1", None, Some(2048)).status, Vuln);
        assert_eq!(
            key_info("1.2.840.10045.2.1", Some("1.3.132.0.34"), None).algorithm,
            "ECDSA P-384"
        );
        assert_eq!(key_info("2.16.840.1.101.3.4.3.18", None, None).status, Pq);
        assert_eq!(key_info("1.2.3.4", None, None).status, Unknown);
    }

    #[test]
    fn sha1_signatures_are_broken() {
        assert_eq!(signature_info("1.2.840.113549.1.1.5").status, Broken);
        assert_eq!(signature_info("1.2.840.10045.4.3.2").status, Vuln);
        assert_eq!(signature_info("2.16.840.1.101.3.4.3.25").status, Pq);
        assert_eq!(signature_info("1.1").status, Unknown);
    }

    #[test]
    fn composite_ml_dsa_is_hybrid() {
        let k = key_info("1.3.6.1.5.5.7.6.46", None, None);
        assert_eq!(
            (k.algorithm.as_str(), k.status),
            ("Composite ML-DSA-65 + ECDSA P-384", Hybrid)
        );
        let s = signature_info("1.3.6.1.5.5.7.6.37");
        assert_eq!(
            (s.algorithm.as_str(), s.status),
            ("Composite ML-DSA-44 + RSA-2048 PSS", Hybrid)
        );
        assert_eq!(
            key_info("1.3.6.1.5.5.7.6.54", None, None).algorithm,
            "Composite ML-DSA-87 + ECDSA P-521"
        );
        // Neighbours on the same arc are not composites.
        assert_eq!(signature_info("1.3.6.1.5.5.7.6.36").status, Unknown);
        assert_eq!(key_info("1.3.6.1.5.5.7.6.55", None, None).status, Unknown);
        let ids: Vec<u8> = COMPOSITE.iter().map(|c| c.0).collect();
        assert_eq!(ids, (37..=54).collect::<Vec<u8>>());
    }

    #[test]
    fn rfc10073_test_certificate() {
        let der = include_bytes!("../testdata/rfc10073-mldsa65-ecdsa-p256.der");
        let c = summarise(der).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.key.algorithm, "Composite ML-DSA-65 + ECDSA P-256");
        assert_eq!((c.key.status, c.signature.status), (Hybrid, Hybrid));
        assert_eq!(c.signature.oid, "1.3.6.1.5.5.7.6.45");
        assert!(c.self_issued);
        assert_eq!(
            c.sha256,
            "fe9146b4063068802981d6836cf92f24d66e6755b5e3da47151e8f85340c3901"
        );
        // Self-signed, so no store vouches for it. The issuer lookup fails before any
        // signature is checked, so this is untrusted rather than unsupported.
        let t = crate::trust::validate(&[der.to_vec()], "www.example.test", 1_800_000_000);
        assert_eq!(t.outcome, crate::TrustOutcome::UnknownIssuer, "{t:?}");
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(summarise(&[]).is_err());
        assert!(summarise(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_err());
    }
}
