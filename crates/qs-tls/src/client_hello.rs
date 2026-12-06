//! Builds the ClientHello records the scanner sends.
//!
//! The prober controls every field so it can offer exactly one version, one
//! cipher suite set or one group at a time. Group probes send an empty
//! `key_share`, so a server that supports the group must answer with a
//! HelloRetryRequest naming it. No fake key material is ever sent.

use clarypt_core::TlsVersion;
use thiserror::Error;

use crate::codec::{put_u16, put_vec};

pub const CONTENT_HANDSHAKE: u8 = 22;
pub const HS_CLIENT_HELLO: u8 = 1;

pub mod ext {
    pub const SERVER_NAME: u16 = 0x0000;
    pub const SUPPORTED_GROUPS: u16 = 0x000A;
    pub const EC_POINT_FORMATS: u16 = 0x000B;
    pub const SIGNATURE_ALGORITHMS: u16 = 0x000D;
    pub const ALPN: u16 = 0x0010;
    pub const PADDING: u16 = 0x0015;
    pub const EXTENDED_MASTER_SECRET: u16 = 0x0017;
    pub const SUPPORTED_VERSIONS: u16 = 0x002B;
    pub const PSK_KEY_EXCHANGE_MODES: u16 = 0x002D;
    pub const KEY_SHARE: u16 = 0x0033;
    pub const RENEGOTIATION_INFO: u16 = 0xFF01;
}

/// Signature schemes offered by default: modern first, then legacy so old servers still answer.
pub const DEFAULT_SIGNATURE_SCHEMES: &[u16] = &[
    0x0904, 0x0905, 0x0906, // ML-DSA-44/65/87 (draft-ietf-tls-mldsa)
    0x0403, 0x0503, 0x0603, // ECDSA P-256/384/521 with SHA-2
    0x0807, 0x0808, // Ed25519, Ed448
    0x0804, 0x0805, 0x0806, // RSA-PSS (rsaEncryption keys)
    0x0809, 0x080A, 0x080B, // RSA-PSS (PSS keys)
    0x0401, 0x0501, 0x0601, // RSA PKCS#1 v1.5 with SHA-2
    0x0201, 0x0203, // RSA and ECDSA with SHA-1, offered so legacy-only servers reveal themselves
];

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BuildError {
    #[error("no versions offered")]
    NoVersions,
    #[error("no cipher suites offered")]
    NoCipherSuites,
    #[error("server name is not a valid DNS name")]
    BadServerName,
    #[error("ClientHello exceeds one TLS record")]
    TooLarge,
}

/// What to offer. Each probe builds one of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloSpec {
    /// Versions offered. TLS 1.3 is sent in `supported_versions`; the legacy field carries
    /// the highest version up to TLS 1.2.
    pub versions: Vec<TlsVersion>,
    pub cipher_suites: Vec<u16>,
    /// Groups listed in `supported_groups`.
    pub groups: Vec<u16>,
    /// Key shares to send (group, public key). Empty for group probes.
    pub key_shares: Vec<(u16, Vec<u8>)>,
    pub signature_schemes: Vec<u16>,
    /// SNI. Must be a DNS name; IP literals are never sent as SNI.
    pub server_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
}

impl ClientHelloSpec {
    /// A TLS 1.3-only probe for one group, with an empty key share.
    pub fn group_probe(group: u16, server_name: Option<String>) -> Self {
        Self {
            versions: vec![TlsVersion::Tls13],
            cipher_suites: crate::suites::TLS13.to_vec(),
            groups: vec![group],
            key_shares: Vec::new(),
            signature_schemes: DEFAULT_SIGNATURE_SCHEMES.to_vec(),
            server_name,
            alpn: Vec::new(),
        }
    }

    /// Build the full record (header included) with the given random values.
    pub fn build(&self, random: &[u8; 32], session_id: &[u8; 32]) -> Result<Vec<u8>, BuildError> {
        let max = *self.versions.iter().max().ok_or(BuildError::NoVersions)?;
        if self.cipher_suites.is_empty() {
            return Err(BuildError::NoCipherSuites);
        }
        let legacy = if max > TlsVersion::Tls12 {
            TlsVersion::Tls12
        } else {
            max
        };
        let offers_tls13 = self.versions.contains(&TlsVersion::Tls13);

        let mut body = Vec::with_capacity(512);
        put_u16(&mut body, legacy.wire());
        body.extend_from_slice(random);
        put_vec(&mut body, 1, session_id).ok_or(BuildError::TooLarge)?;
        let mut suites = Vec::with_capacity(self.cipher_suites.len() * 2);
        for s in &self.cipher_suites {
            put_u16(&mut suites, *s);
        }
        put_vec(&mut body, 2, &suites).ok_or(BuildError::TooLarge)?;
        put_vec(&mut body, 1, &[0]).ok_or(BuildError::TooLarge)?; // null compression only

        let mut exts = Vec::with_capacity(256);
        if let Some(name) = &self.server_name {
            let name = valid_sni(name).ok_or(BuildError::BadServerName)?;
            let mut entry = vec![0u8]; // host_name
            put_vec(&mut entry, 2, name.as_bytes()).ok_or(BuildError::BadServerName)?;
            let mut list = Vec::new();
            put_vec(&mut list, 2, &entry).ok_or(BuildError::BadServerName)?;
            push_ext(&mut exts, ext::SERVER_NAME, &list)?;
        }
        if !self.groups.is_empty() {
            push_ext(&mut exts, ext::SUPPORTED_GROUPS, &u16_list(&self.groups)?)?;
            push_ext(&mut exts, ext::EC_POINT_FORMATS, &[1, 0])?;
        }
        if !self.signature_schemes.is_empty() && max >= TlsVersion::Tls12 {
            push_ext(
                &mut exts,
                ext::SIGNATURE_ALGORITHMS,
                &u16_list(&self.signature_schemes)?,
            )?;
        }
        if !self.alpn.is_empty() {
            let mut protos = Vec::new();
            for p in &self.alpn {
                put_vec(&mut protos, 1, p).ok_or(BuildError::TooLarge)?;
            }
            let mut list = Vec::new();
            put_vec(&mut list, 2, &protos).ok_or(BuildError::TooLarge)?;
            push_ext(&mut exts, ext::ALPN, &list)?;
        }
        push_ext(&mut exts, ext::EXTENDED_MASTER_SECRET, &[])?;
        push_ext(&mut exts, ext::RENEGOTIATION_INFO, &[0])?;
        if offers_tls13 {
            let mut versions: Vec<TlsVersion> = self.versions.clone();
            versions.sort_unstable_by(|a, b| b.cmp(a));
            versions.dedup();
            let mut v = Vec::new();
            for ver in versions {
                put_u16(&mut v, ver.wire());
            }
            let mut list = Vec::new();
            put_vec(&mut list, 1, &v).ok_or(BuildError::TooLarge)?;
            push_ext(&mut exts, ext::SUPPORTED_VERSIONS, &list)?;
            push_ext(&mut exts, ext::PSK_KEY_EXCHANGE_MODES, &[1, 1])?; // psk_dhe_ke
            let mut shares = Vec::new();
            for (group, key) in &self.key_shares {
                put_u16(&mut shares, *group);
                put_vec(&mut shares, 2, key).ok_or(BuildError::TooLarge)?;
            }
            let mut list = Vec::new();
            put_vec(&mut list, 2, &shares).ok_or(BuildError::TooLarge)?;
            push_ext(&mut exts, ext::KEY_SHARE, &list)?;
        }

        // RFC 7685: some middleboxes hang on ClientHellos of 256 to 511 bytes.
        let unpadded = body.len() + 2 + exts.len();
        if (256..512).contains(&(unpadded + 4)) {
            let pad = 512usize.saturating_sub(unpadded + 4 + 4);
            push_ext(&mut exts, ext::PADDING, &vec![0; pad])?;
        }
        put_vec(&mut body, 2, &exts).ok_or(BuildError::TooLarge)?;

        let mut hs = vec![HS_CLIENT_HELLO];
        put_vec(&mut hs, 3, &body).ok_or(BuildError::TooLarge)?;
        if hs.len() > 1 << 14 {
            return Err(BuildError::TooLarge);
        }
        let record_version = if max == TlsVersion::Ssl3 { 0x0300 } else { 0x0301 };
        let mut rec = vec![CONTENT_HANDSHAKE];
        put_u16(&mut rec, record_version);
        put_vec(&mut rec, 2, &hs).ok_or(BuildError::TooLarge)?;
        Ok(rec)
    }
}

fn push_ext(out: &mut Vec<u8>, kind: u16, data: &[u8]) -> Result<(), BuildError> {
    put_u16(out, kind);
    put_vec(out, 2, data).ok_or(BuildError::TooLarge)
}

fn u16_list(items: &[u16]) -> Result<Vec<u8>, BuildError> {
    let mut v = Vec::with_capacity(items.len() * 2);
    for i in items {
        put_u16(&mut v, *i);
    }
    let mut out = Vec::new();
    put_vec(&mut out, 2, &v).ok_or(BuildError::TooLarge)?;
    Ok(out)
}

/// SNI must be an ASCII DNS name (RFC 6066): no IP literals, no trailing dot.
fn valid_sni(name: &str) -> Option<&str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let ok = !name.is_empty()
        && name.len() <= 253
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    ok.then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{DecodeError, Reader};

    fn spec() -> ClientHelloSpec {
        ClientHelloSpec::group_probe(0x11EC, Some("example.com".into()))
    }

    /// Walk the record and return (legacy version, suites, extension types).
    fn parse(rec: &[u8]) -> Result<(u16, Vec<u16>, Vec<u16>), DecodeError> {
        let mut r = Reader::new(rec);
        assert_eq!(r.u8()?, CONTENT_HANDSHAKE);
        r.u16()?;
        let mut hs = r.vec16()?;
        r.finish("record")?;
        assert_eq!(hs.u8()?, HS_CLIENT_HELLO);
        let mut body = hs.vec24()?;
        let legacy = body.u16()?;
        body.take(32)?;
        assert_eq!(body.vec8()?.remaining(), 32);
        let mut s = body.vec16()?;
        let mut suites = Vec::new();
        while !s.is_empty() {
            suites.push(s.u16()?);
        }
        assert_eq!(body.vec8()?.rest(), &[0]);
        let mut e = body.vec16()?;
        body.finish("body")?;
        let mut kinds = Vec::new();
        while !e.is_empty() {
            kinds.push(e.u16()?);
            e.vec16()?;
        }
        Ok((legacy, suites, kinds))
    }

    #[test]
    fn group_probe_is_well_formed() -> Result<(), Box<dyn std::error::Error>> {
        let rec = spec().build(&[7; 32], &[9; 32])?;
        let (legacy, suites, kinds) = parse(&rec)?;
        assert_eq!(legacy, 0x0303);
        assert_eq!(suites, crate::suites::TLS13);
        for k in [
            ext::SERVER_NAME,
            ext::SUPPORTED_GROUPS,
            ext::SUPPORTED_VERSIONS,
            ext::KEY_SHARE,
        ] {
            assert!(kinds.contains(&k), "missing extension {k:#06x}");
        }
        let hs_len = rec.len() - 5;
        assert!(!(256..512).contains(&hs_len), "padding rule violated: {hs_len}");
        Ok(())
    }

    #[test]
    fn legacy_probe_has_no_tls13_extensions() -> Result<(), Box<dyn std::error::Error>> {
        let s = ClientHelloSpec {
            versions: vec![TlsVersion::Tls10],
            cipher_suites: vec![0x002F],
            groups: vec![],
            key_shares: vec![],
            signature_schemes: DEFAULT_SIGNATURE_SCHEMES.to_vec(),
            server_name: None,
            alpn: vec![],
        };
        let (legacy, _, kinds) = parse(&s.build(&[0; 32], &[0; 32])?)?;
        assert_eq!(legacy, 0x0301);
        assert!(!kinds.contains(&ext::SUPPORTED_VERSIONS));
        assert!(!kinds.contains(&ext::SIGNATURE_ALGORITHMS));
        Ok(())
    }

    #[test]
    fn rejects_bad_input() {
        let mut s = spec();
        s.server_name = Some("192.0.2.1".into());
        assert_eq!(s.build(&[0; 32], &[0; 32]).err(), Some(BuildError::BadServerName));
        s.server_name = Some("bad name.com".into());
        assert_eq!(s.build(&[0; 32], &[0; 32]).err(), Some(BuildError::BadServerName));
        s.server_name = None;
        s.cipher_suites.clear();
        assert_eq!(
            s.build(&[0; 32], &[0; 32]).err(),
            Some(BuildError::NoCipherSuites)
        );
        s.versions.clear();
        assert_eq!(s.build(&[0; 32], &[0; 32]).err(), Some(BuildError::NoVersions));
    }
}
