//! Cipher suite registry (IANA "TLS Cipher Suites"), split into key exchange,
//! authentication and bulk cipher so each part is scored on its own.
//!
//! In TLS 1.3 the suite names only the AEAD and hash. Key exchange comes from
//! the negotiated group and authentication from the certificate, so those
//! parts are [`Kex::Negotiated`] and [`Auth::Negotiated`] here and are never
//! inferred from the suite.

use serde::{Deserialize, Serialize};

use crate::algorithm::{Primitive, QuantumStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kex {
    /// TLS 1.3: taken from the negotiated group.
    Negotiated,
    /// RSA key transport. No forward secrecy.
    Rsa,
    Dhe,
    Ecdhe,
    /// Static DH or ECDH from the certificate. No forward secrecy.
    Dh,
    Ecdh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Auth {
    /// TLS 1.3: taken from the certificate and the handshake signature.
    Negotiated,
    Rsa,
    Ecdsa,
    Dss,
    /// No authentication. Open to interception.
    Anon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    Aes128Ccm,
    Aes256Ccm,
    Aes128Ccm8,
    Aes256Ccm8,
    Chacha20Poly1305,
    Aes128Cbc,
    Aes256Cbc,
    Camellia128Cbc,
    Camellia256Cbc,
    SeedCbc,
    IdeaCbc,
    TripleDesCbc,
    DesCbc,
    Des40Cbc,
    Rc2Cbc40,
    Rc4_128,
    Rc4_40,
    Null,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mac {
    /// Integrity comes from the AEAD cipher.
    Aead,
    Md5,
    Sha1,
    Sha256,
    Sha384,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "SuiteCode")]
pub struct CipherSuite {
    pub code: u16,
    /// IANA name.
    pub name: crate::TableName,
    pub kex: Kex,
    pub auth: Auth,
    pub cipher: Cipher,
    pub mac: Mac,
    /// Export-grade (40/56-bit) suite.
    pub export: bool,
}

impl Kex {
    /// `None` for TLS 1.3, where the group decides.
    pub const fn status(self) -> Option<QuantumStatus> {
        match self {
            Self::Negotiated => None,
            Self::Rsa | Self::Dhe | Self::Ecdhe | Self::Dh | Self::Ecdh => {
                Some(QuantumStatus::QuantumVulnerable)
            }
        }
    }

    pub const fn forward_secret(self) -> Option<bool> {
        match self {
            Self::Negotiated => Some(true),
            Self::Dhe | Self::Ecdhe => Some(true),
            Self::Rsa | Self::Dh | Self::Ecdh => Some(false),
        }
    }

    /// CycloneDX primitive: RSA transport is public-key encryption, the rest key agreement.
    pub const fn primitive(self) -> Primitive {
        match self {
            Self::Rsa => Primitive::Pke,
            Self::Negotiated => Primitive::Unknown,
            Self::Dhe | Self::Ecdhe | Self::Dh | Self::Ecdh => Primitive::KeyAgree,
        }
    }
}

impl Auth {
    /// `None` for TLS 1.3, where the certificate decides.
    pub const fn status(self) -> Option<QuantumStatus> {
        match self {
            Self::Negotiated => None,
            Self::Rsa | Self::Ecdsa => Some(QuantumStatus::QuantumVulnerable),
            // DSA signing was withdrawn in FIPS 186-5.
            Self::Dss | Self::Anon => Some(QuantumStatus::ClassicallyBroken),
        }
    }
}

impl Cipher {
    pub const fn status(self) -> QuantumStatus {
        match self {
            Self::Aes256Gcm
            | Self::Aes256Ccm
            | Self::Aes256Ccm8
            | Self::Chacha20Poly1305
            | Self::Aes256Cbc
            | Self::Camellia256Cbc => QuantumStatus::QuantumResistant,
            Self::Aes128Gcm
            | Self::Aes128Ccm
            | Self::Aes128Ccm8
            | Self::Aes128Cbc
            | Self::Camellia128Cbc
            | Self::SeedCbc => QuantumStatus::QuantumWeakened,
            // 64-bit blocks (Sweet32), short keys, RC4 and no encryption at all.
            Self::IdeaCbc
            | Self::TripleDesCbc
            | Self::DesCbc
            | Self::Des40Cbc
            | Self::Rc2Cbc40
            | Self::Rc4_128
            | Self::Rc4_40
            | Self::Null => QuantumStatus::ClassicallyBroken,
        }
    }

    pub const fn is_cbc(self) -> bool {
        matches!(
            self,
            Self::Aes128Cbc
                | Self::Aes256Cbc
                | Self::Camellia128Cbc
                | Self::Camellia256Cbc
                | Self::SeedCbc
                | Self::IdeaCbc
                | Self::TripleDesCbc
                | Self::DesCbc
                | Self::Des40Cbc
                | Self::Rc2Cbc40
        )
    }

    pub const fn primitive(self) -> Primitive {
        match self {
            Self::Aes128Gcm
            | Self::Aes256Gcm
            | Self::Aes128Ccm
            | Self::Aes256Ccm
            | Self::Aes128Ccm8
            | Self::Aes256Ccm8
            | Self::Chacha20Poly1305 => Primitive::Ae,
            Self::Rc4_128 | Self::Rc4_40 => Primitive::StreamCipher,
            Self::Null => Primitive::Other,
            _ => Primitive::BlockCipher,
        }
    }
}

/// Order used to pick the weakest part: broken is worst, unknown counts as worst
/// too because it was not assessed.
const fn rank(s: QuantumStatus) -> u8 {
    match s {
        QuantumStatus::ClassicallyBroken | QuantumStatus::Unknown => 0,
        QuantumStatus::QuantumVulnerable => 1,
        QuantumStatus::QuantumWeakened => 2,
        QuantumStatus::Hybrid => 3,
        QuantumStatus::QuantumResistant => 4,
    }
}

/// A stored suite is read back by its code; the rest comes from the registry,
/// so a report cannot name a suite this build does not know.
#[derive(Deserialize)]
struct SuiteCode {
    code: u16,
}

impl TryFrom<SuiteCode> for CipherSuite {
    type Error = String;

    fn try_from(c: SuiteCode) -> Result<Self, String> {
        Self::by_code(c.code)
            .copied()
            .ok_or_else(|| format!("unknown cipher suite 0x{:04x}", c.code))
    }
}

impl CipherSuite {
    pub fn by_code(code: u16) -> Option<&'static CipherSuite> {
        SUITES.iter().find(|s| s.code == code)
    }

    pub fn by_name(name: &str) -> Option<&'static CipherSuite> {
        SUITES.iter().find(|s| s.name.eq_ignore_ascii_case(name))
    }

    pub const fn is_tls13(&self) -> bool {
        matches!(self.kex, Kex::Negotiated)
    }

    /// Broken today regardless of quantum computers: export, anonymous, NULL,
    /// RC4, DES, 3DES, IDEA, MD5 integrity or DSS authentication.
    pub const fn classically_broken(&self) -> bool {
        self.export
            || matches!(self.mac, Mac::Md5)
            || matches!(self.cipher.status(), QuantumStatus::ClassicallyBroken)
            || matches!(self.auth.status(), Some(QuantumStatus::ClassicallyBroken))
    }

    /// Weakest status across the parts this suite fixes. For TLS 1.3 suites only
    /// the cipher counts; the group and certificate are assessed separately.
    pub fn weakest(&self) -> QuantumStatus {
        if self.classically_broken() {
            return QuantumStatus::ClassicallyBroken;
        }
        [self.kex.status(), self.auth.status(), Some(self.cipher.status())]
            .into_iter()
            .flatten()
            .min_by_key(|s| rank(*s))
            .unwrap_or(QuantumStatus::Unknown)
    }
}

const fn s(code: u16, name: &'static str, kex: Kex, auth: Auth, cipher: Cipher, mac: Mac) -> CipherSuite {
    CipherSuite {
        code,
        name,
        kex,
        auth,
        cipher,
        mac,
        export: false,
    }
}

const fn x(code: u16, name: &'static str, kex: Kex, auth: Auth, cipher: Cipher, mac: Mac) -> CipherSuite {
    CipherSuite {
        export: true,
        ..s(code, name, kex, auth, cipher, mac)
    }
}

use Auth::{Anon, Dss, Ecdsa as EcdsaA, Negotiated as AuthN, Rsa as RsaA};
use Cipher::*;
use Kex::{Dh, Dhe, Ecdh, Ecdhe, Negotiated as KexN, Rsa as RsaK};
use Mac::{Aead, Md5, Sha1, Sha256, Sha384};

/// Suites the scanner can name. A code not listed here is reported as unknown.
#[rustfmt::skip]
pub const SUITES: &[CipherSuite] = &[
    // TLS 1.3 (RFC 8446)
    s(0x1301, "TLS_AES_128_GCM_SHA256", KexN, AuthN, Aes128Gcm, Aead),
    s(0x1302, "TLS_AES_256_GCM_SHA384", KexN, AuthN, Aes256Gcm, Aead),
    s(0x1303, "TLS_CHACHA20_POLY1305_SHA256", KexN, AuthN, Chacha20Poly1305, Aead),
    s(0x1304, "TLS_AES_128_CCM_SHA256", KexN, AuthN, Aes128Ccm, Aead),
    s(0x1305, "TLS_AES_128_CCM_8_SHA256", KexN, AuthN, Aes128Ccm8, Aead),
    // ECDHE with AEAD
    s(0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", Ecdhe, EcdsaA, Aes128Gcm, Aead),
    s(0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", Ecdhe, EcdsaA, Aes256Gcm, Aead),
    s(0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", Ecdhe, RsaA, Aes128Gcm, Aead),
    s(0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", Ecdhe, RsaA, Aes256Gcm, Aead),
    s(0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", Ecdhe, RsaA, Chacha20Poly1305, Aead),
    s(0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", Ecdhe, EcdsaA, Chacha20Poly1305, Aead),
    s(0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", Ecdhe, EcdsaA, Aes128Ccm, Aead),
    s(0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM", Ecdhe, EcdsaA, Aes256Ccm, Aead),
    s(0xC0AE, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", Ecdhe, EcdsaA, Aes128Ccm8, Aead),
    s(0xC0AF, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", Ecdhe, EcdsaA, Aes256Ccm8, Aead),
    // DHE with AEAD
    s(0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", Dhe, RsaA, Aes128Gcm, Aead),
    s(0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", Dhe, RsaA, Aes256Gcm, Aead),
    s(0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", Dhe, RsaA, Chacha20Poly1305, Aead),
    s(0xC09E, "TLS_DHE_RSA_WITH_AES_128_CCM", Dhe, RsaA, Aes128Ccm, Aead),
    s(0xC09F, "TLS_DHE_RSA_WITH_AES_256_CCM", Dhe, RsaA, Aes256Ccm, Aead),
    s(0x00A2, "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", Dhe, Dss, Aes128Gcm, Aead),
    s(0x00A3, "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384", Dhe, Dss, Aes256Gcm, Aead),
    // ECDHE and DHE with CBC
    s(0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", Ecdhe, EcdsaA, Aes128Cbc, Sha256),
    s(0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", Ecdhe, EcdsaA, Aes256Cbc, Sha384),
    s(0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", Ecdhe, RsaA, Aes128Cbc, Sha256),
    s(0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", Ecdhe, RsaA, Aes256Cbc, Sha384),
    s(0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", Ecdhe, EcdsaA, Aes128Cbc, Sha1),
    s(0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", Ecdhe, EcdsaA, Aes256Cbc, Sha1),
    s(0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", Ecdhe, RsaA, Aes128Cbc, Sha1),
    s(0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", Ecdhe, RsaA, Aes256Cbc, Sha1),
    s(0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", Dhe, RsaA, Aes128Cbc, Sha256),
    s(0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", Dhe, RsaA, Aes256Cbc, Sha256),
    s(0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", Dhe, RsaA, Aes128Cbc, Sha1),
    s(0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", Dhe, RsaA, Aes256Cbc, Sha1),
    s(0x0045, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", Dhe, RsaA, Camellia128Cbc, Sha1),
    s(0x0088, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", Dhe, RsaA, Camellia256Cbc, Sha1),
    s(0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", Dhe, Dss, Aes128Cbc, Sha1),
    s(0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", Dhe, Dss, Aes256Cbc, Sha1),
    s(0x0040, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", Dhe, Dss, Aes128Cbc, Sha256),
    s(0x006A, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", Dhe, Dss, Aes256Cbc, Sha256),
    // RSA key transport
    s(0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256", RsaK, RsaA, Aes128Gcm, Aead),
    s(0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384", RsaK, RsaA, Aes256Gcm, Aead),
    s(0xC09C, "TLS_RSA_WITH_AES_128_CCM", RsaK, RsaA, Aes128Ccm, Aead),
    s(0xC09D, "TLS_RSA_WITH_AES_256_CCM", RsaK, RsaA, Aes256Ccm, Aead),
    s(0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256", RsaK, RsaA, Aes128Cbc, Sha256),
    s(0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256", RsaK, RsaA, Aes256Cbc, Sha256),
    s(0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", RsaK, RsaA, Aes128Cbc, Sha1),
    s(0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", RsaK, RsaA, Aes256Cbc, Sha1),
    s(0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", RsaK, RsaA, Camellia128Cbc, Sha1),
    s(0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", RsaK, RsaA, Camellia256Cbc, Sha1),
    s(0x0096, "TLS_RSA_WITH_SEED_CBC_SHA", RsaK, RsaA, SeedCbc, Sha1),
    s(0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA", RsaK, RsaA, IdeaCbc, Sha1),
    // Static ECDH and DH
    s(0xC004, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA", Ecdh, EcdsaA, Aes128Cbc, Sha1),
    s(0xC005, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA", Ecdh, EcdsaA, Aes256Cbc, Sha1),
    s(0xC00E, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA", Ecdh, RsaA, Aes128Cbc, Sha1),
    s(0xC00F, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA", Ecdh, RsaA, Aes256Cbc, Sha1),
    s(0xC02D, "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256", Ecdh, EcdsaA, Aes128Gcm, Aead),
    s(0xC031, "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", Ecdh, RsaA, Aes128Gcm, Aead),
    s(0x0030, "TLS_DH_DSS_WITH_AES_128_CBC_SHA", Dh, Dss, Aes128Cbc, Sha1),
    s(0x0031, "TLS_DH_RSA_WITH_AES_128_CBC_SHA", Dh, RsaA, Aes128Cbc, Sha1),
    // 3DES
    s(0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", Ecdhe, RsaA, TripleDesCbc, Sha1),
    s(0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", Ecdhe, EcdsaA, TripleDesCbc, Sha1),
    s(0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", Dhe, RsaA, TripleDesCbc, Sha1),
    s(0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", Dhe, Dss, TripleDesCbc, Sha1),
    s(0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", RsaK, RsaA, TripleDesCbc, Sha1),
    // RC4
    s(0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA", Ecdhe, RsaA, Rc4_128, Sha1),
    s(0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", Ecdhe, EcdsaA, Rc4_128, Sha1),
    s(0x0005, "TLS_RSA_WITH_RC4_128_SHA", RsaK, RsaA, Rc4_128, Sha1),
    s(0x0004, "TLS_RSA_WITH_RC4_128_MD5", RsaK, RsaA, Rc4_128, Md5),
    // DES
    s(0x0009, "TLS_RSA_WITH_DES_CBC_SHA", RsaK, RsaA, DesCbc, Sha1),
    s(0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA", Dhe, RsaA, DesCbc, Sha1),
    s(0x0012, "TLS_DHE_DSS_WITH_DES_CBC_SHA", Dhe, Dss, DesCbc, Sha1),
    // NULL encryption
    s(0x0001, "TLS_RSA_WITH_NULL_MD5", RsaK, RsaA, Null, Md5),
    s(0x0002, "TLS_RSA_WITH_NULL_SHA", RsaK, RsaA, Null, Sha1),
    s(0x003B, "TLS_RSA_WITH_NULL_SHA256", RsaK, RsaA, Null, Sha256),
    s(0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA", Ecdhe, RsaA, Null, Sha1),
    s(0xC006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA", Ecdhe, EcdsaA, Null, Sha1),
    // Anonymous
    s(0x0018, "TLS_DH_anon_WITH_RC4_128_MD5", Dhe, Anon, Rc4_128, Md5),
    s(0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", Dhe, Anon, TripleDesCbc, Sha1),
    s(0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA", Dhe, Anon, Aes128Cbc, Sha1),
    s(0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA", Dhe, Anon, Aes256Cbc, Sha1),
    s(0x00A6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256", Dhe, Anon, Aes128Gcm, Aead),
    s(0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA", Ecdhe, Anon, Aes128Cbc, Sha1),
    s(0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA", Ecdhe, Anon, Aes256Cbc, Sha1),
    // Export grade
    x(0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5", RsaK, RsaA, Rc4_40, Md5),
    x(0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", RsaK, RsaA, Rc2Cbc40, Md5),
    x(0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", RsaK, RsaA, Des40Cbc, Sha1),
    x(0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", Dhe, RsaA, Des40Cbc, Sha1),
    x(0x0011, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA", Dhe, Dss, Des40Cbc, Sha1),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_suites_come_from_the_table() {
        let known = serde_json::to_string(&CipherSuite::by_code(0x1301)).unwrap_or_default();
        let back: Option<CipherSuite> = serde_json::from_str(&known).ok();
        assert_eq!(back.map(|s| s.name), Some("TLS_AES_128_GCM_SHA256"));
        assert!(serde_json::from_str::<CipherSuite>(r#"{"code":65535,"name":"made up"}"#).is_err());
    }

    #[test]
    fn codes_and_names_are_unique() {
        let mut codes: Vec<u16> = SUITES.iter().map(|s| s.code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), SUITES.len());
        let mut names: Vec<&str> = SUITES.iter().map(|s| s.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), SUITES.len());
    }

    #[test]
    fn names_agree_with_parts() {
        for s in SUITES {
            let n = s.name;
            assert_eq!(s.is_tls13(), !n.contains("_WITH_"), "{n}");
            assert_eq!(s.export, n.contains("EXPORT"), "{n}");
            assert_eq!(matches!(s.auth, Auth::Anon), n.contains("anon"), "{n}");
            assert_eq!(matches!(s.mac, Mac::Md5), n.ends_with("MD5"), "{n}");
            assert_eq!(matches!(s.cipher, Cipher::Null), n.contains("NULL"), "{n}");
            assert_eq!(s.cipher.is_cbc(), n.contains("CBC"), "{n}");
            let ecdhe = n.starts_with("TLS_ECDHE_") || n.starts_with("TLS_ECDH_anon");
            assert_eq!(matches!(s.kex, Kex::Ecdhe), ecdhe, "{n}");
            assert_eq!(matches!(s.kex, Kex::Rsa), n.starts_with("TLS_RSA_"), "{n}");
        }
    }

    #[test]
    fn tls13_suite_leaves_kex_to_the_group() {
        let s = CipherSuite::by_code(0x1302);
        assert!(s.is_some_and(|s| s.kex.status().is_none() && s.auth.status().is_none()));
        assert_eq!(s.map(CipherSuite::weakest), Some(QuantumStatus::QuantumResistant));
    }

    #[test]
    fn weakest_part_wins() {
        let ecdhe = CipherSuite::by_name("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384");
        assert_eq!(
            ecdhe.map(CipherSuite::weakest),
            Some(QuantumStatus::QuantumVulnerable)
        );
        for broken in [
            "TLS_RSA_WITH_RC4_128_SHA",
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            "TLS_DH_anon_WITH_AES_256_CBC_SHA",
            "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
            "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
        ] {
            let s = CipherSuite::by_name(broken);
            assert!(s.is_some_and(CipherSuite::classically_broken), "{broken}");
        }
    }

    #[test]
    fn static_kex_has_no_forward_secrecy() {
        let s = CipherSuite::by_name("TLS_RSA_WITH_AES_128_GCM_SHA256");
        assert_eq!(s.and_then(|s| s.kex.forward_secret()), Some(false));
        let s = CipherSuite::by_name("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
        assert_eq!(s.and_then(|s| s.kex.forward_secret()), Some(true));
    }
}
