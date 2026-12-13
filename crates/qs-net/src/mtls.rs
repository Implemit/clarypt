//! Mutual TLS (mTLS): does a server ask for client certificates, and with what.
//!
//! Every TLS scan reads the server's CertificateRequest where the handshake
//! carries one. TLS 1.2 and earlier send it in plaintext, so the raw prober reads
//! it from the suite enumeration it already runs. TLS 1.3 encrypts it, so one
//! rustls handshake records it (see `clarypt_tls::client_auth`). Each version
//! tested gives one [`MtlsReport`]. A report is never read as a pass: `NotTested`
//! means nothing is known, and findings come only from requests that were seen.

use std::net::SocketAddr;

use clarypt_core::{EvidenceState, FindingClass, Severity, TlsVersion};
use clarypt_tls::{CertRequest, ClientAuthProbe, distinguished_name_text};
use serde::{Deserialize, Serialize};

use crate::findings::Finding;

/// Whether the server asked for a client certificate during the handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientCertState {
    /// A CertificateRequest was seen.
    Requested,
    /// The handshake got past the point where a request would be and none came.
    NotRequested,
    /// The handshake failed before that point, so nothing is known.
    NotTested,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtlsReport {
    pub host: String,
    pub port: u16,
    /// The address the handshake reached, when known.
    pub addr: Option<SocketAddr>,
    pub tls_version: String,
    pub state: ClientCertState,
    /// Signature schemes the server accepts for the client's signature, by name,
    /// or as `0x....` when the code is not known here.
    pub signature_schemes: Vec<String>,
    /// How many CA names the server sent in the request.
    pub ca_count: usize,
    /// The CA names as text, at most [`clarypt_tls::client_auth::MAX_CA_NAMES`].
    pub ca_names: Vec<String>,
    pub accepts_weak_signature: bool,
    pub offers_pq_signature: bool,
    /// The whole request was read. `false` for a request that was seen but could
    /// not be read in full, so its lists say nothing.
    pub parsed: bool,
    /// How the request was read, or why it was not.
    pub note: Option<String>,
}

impl MtlsReport {
    /// A report for a version where no request was seen.
    pub fn without_request(host: &str, port: u16, version: &str, state: ClientCertState, note: &str) -> Self {
        Self {
            host: host.to_owned(),
            port,
            addr: None,
            tls_version: version.to_owned(),
            state,
            signature_schemes: Vec::new(),
            ca_count: 0,
            ca_names: Vec::new(),
            accepts_weak_signature: false,
            offers_pq_signature: false,
            parsed: false,
            note: Some(note.to_owned()),
        }
    }

    pub fn requested(&self) -> bool {
        self.state == ClientCertState::Requested
    }
}

fn sig_scheme_name(code: u16) -> Option<&'static str> {
    Some(match code {
        0x0101 => "rsa_pkcs1_md5",
        0x0102 => "dsa_md5",
        0x0103 => "ecdsa_md5",
        0x0201 => "rsa_pkcs1_sha1",
        0x0202 => "dsa_sha1",
        0x0203 => "ecdsa_sha1",
        0x0301 => "rsa_pkcs1_sha224",
        0x0302 => "dsa_sha224",
        0x0303 => "ecdsa_sha224",
        0x0401 => "rsa_pkcs1_sha256",
        0x0402 => "dsa_sha256",
        0x0403 => "ecdsa_secp256r1_sha256",
        0x0501 => "rsa_pkcs1_sha384",
        0x0502 => "dsa_sha384",
        0x0503 => "ecdsa_secp384r1_sha384",
        0x0601 => "rsa_pkcs1_sha512",
        0x0602 => "dsa_sha512",
        0x0603 => "ecdsa_secp521r1_sha512",
        0x0804 => "rsa_pss_rsae_sha256",
        0x0805 => "rsa_pss_rsae_sha384",
        0x0806 => "rsa_pss_rsae_sha512",
        0x0807 => "ed25519",
        0x0808 => "ed448",
        0x0809 => "rsa_pss_pss_sha256",
        0x080A => "rsa_pss_pss_sha384",
        0x080B => "rsa_pss_pss_sha512",
        0x081A => "ecdsa_brainpoolP256r1tls13_sha256",
        0x081B => "ecdsa_brainpoolP384r1tls13_sha384",
        0x081C => "ecdsa_brainpoolP512r1tls13_sha512",
        // IANA registered these from draft-ietf-tls-mldsa, not yet a published RFC.
        0x0904 => "mldsa44",
        0x0905 => "mldsa65",
        0x0906 => "mldsa87",
        // From draft-reddy-tls-slhdsa.
        0x0911 => "slhdsa_sha2_128s",
        0x0912 => "slhdsa_sha2_128f",
        0x0913 => "slhdsa_sha2_192s",
        0x0914 => "slhdsa_sha2_192f",
        0x0915 => "slhdsa_sha2_256s",
        0x0916 => "slhdsa_sha2_256f",
        0x0917 => "slhdsa_shake_128s",
        0x0918 => "slhdsa_shake_128f",
        0x0919 => "slhdsa_shake_192s",
        0x091A => "slhdsa_shake_192f",
        0x091B => "slhdsa_shake_256s",
        0x091C => "slhdsa_shake_256f",
        _ => return None,
    })
}

/// SHA-1 and MD5 schemes.
fn is_weak_scheme(code: u16) -> bool {
    matches!(code, 0x0101..=0x0103 | 0x0201..=0x0203)
}

/// ML-DSA and SLH-DSA schemes.
fn is_pq_scheme(code: u16) -> bool {
    matches!(code, 0x0904..=0x0906 | 0x0911..=0x091C)
}

fn scheme_label(code: u16) -> String {
    sig_scheme_name(code).map_or_else(|| format!("0x{code:04x}"), str::to_owned)
}

fn requested(
    host: &str,
    port: u16,
    version: &str,
    codes: &[u16],
    names: &[&[u8]],
    ca_count: usize,
) -> MtlsReport {
    MtlsReport {
        host: host.to_owned(),
        port,
        addr: None,
        tls_version: version.to_owned(),
        state: ClientCertState::Requested,
        signature_schemes: codes.iter().map(|c| scheme_label(*c)).collect(),
        ca_count,
        ca_names: names
            .iter()
            .take(clarypt_tls::client_auth::MAX_CA_NAMES)
            .map(|n| distinguished_name_text(n).unwrap_or_else(|| "(unreadable name)".to_owned()))
            .collect(),
        accepts_weak_signature: codes.iter().any(|c| is_weak_scheme(*c)),
        offers_pq_signature: codes.iter().any(|c| is_pq_scheme(*c)),
        parsed: true,
        note: None,
    }
}

/// The name list of a CertificateRequest (`DistinguishedName certificate_authorities<0..2^16-1>`).
fn dn_list(bytes: &[u8]) -> Option<Vec<&[u8]>> {
    let mut off = 0usize;
    let mut out = Vec::new();
    while off < bytes.len() {
        let len = usize::from(u16::from_be_bytes([*bytes.get(off)?, *bytes.get(off + 1)?]));
        off += 2;
        if len == 0 {
            return None;
        }
        out.push(bytes.get(off..off + len)?);
        off += len;
    }
    Some(out)
}

fn u16_at(body: &[u8], off: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([
        *body.get(off)?,
        *body.get(off + 1)?,
    ])))
}

/// Parse a TLS 1.2 `CertificateRequest` body (RFC 5246 section 7.4.4), without
/// the handshake header.
pub fn parse_certificate_request_tls12(host: &str, port: u16, body: &[u8]) -> Option<MtlsReport> {
    let cert_types_len = usize::from(*body.first()?);
    let mut off = 1 + cert_types_len;
    let sig_len = u16_at(body, off)?;
    off += 2;
    if !sig_len.is_multiple_of(2) {
        return None;
    }
    let codes: Vec<u16> = body
        .get(off..off + sig_len)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect();
    off += sig_len;
    let ca_len = u16_at(body, off)?;
    off += 2;
    let names = dn_list(body.get(off..off + ca_len)?)?;
    if off + ca_len != body.len() {
        return None;
    }
    Some(requested(host, port, "TLS 1.2", &codes, &names, names.len()))
}

/// Parse a TLS 1.0 or 1.1 `CertificateRequest` body (RFC 4346 section 7.4.4). It has
/// no signature scheme list: the client always signs with MD5 and SHA-1 together.
pub fn parse_certificate_request_tls10(
    host: &str,
    port: u16,
    version: &str,
    body: &[u8],
) -> Option<MtlsReport> {
    let cert_types_len = usize::from(*body.first()?);
    let off = 1 + cert_types_len;
    let ca_len = u16_at(body, off)?;
    let names = dn_list(body.get(off + 2..off + 2 + ca_len)?)?;
    if off + 2 + ca_len != body.len() {
        return None;
    }
    let mut r = requested(host, port, version, &[], &names, names.len());
    r.signature_schemes = vec!["md5_sha1".to_owned()];
    r.accepts_weak_signature = true;
    Some(r)
}

/// Parse a TLS 1.3 `CertificateRequest` body (RFC 8446 section 4.3.2), for
/// decrypted captures. Live scans read TLS 1.3 requests through rustls instead.
pub fn parse_certificate_request_tls13(host: &str, port: u16, body: &[u8]) -> Option<MtlsReport> {
    let ctx_len = usize::from(*body.first()?);
    let mut off = 1 + ctx_len;
    let exts_len = u16_at(body, off)?;
    off += 2;
    let end = off + exts_len;
    if end != body.len() {
        return None;
    }
    let mut codes = Vec::new();
    let mut names = Vec::new();
    while off < end {
        let ext_type = u16_at(body, off)?;
        let ext_len = u16_at(body, off + 2)?;
        off += 4;
        let ext = body.get(off..off + ext_len)?;
        off += ext_len;
        match ext_type {
            // signature_algorithms
            13 => {
                let list = ext.get(2..2 + u16_at(ext, 0)?)?;
                codes.extend(list.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)));
            }
            // certificate_authorities
            47 => names = dn_list(ext.get(2..2 + u16_at(ext, 0)?)?)?,
            _ => {}
        }
    }
    if off != end {
        return None;
    }
    let count = names.len();
    Some(requested(host, port, "TLS 1.3", &codes, &names, count))
}

/// The report for one TLS 1.3 rustls probe.
pub fn from_tls13_probe(host: &str, port: u16, p: &ClientAuthProbe) -> MtlsReport {
    let mut r = match &p.request {
        None => MtlsReport::without_request(
            host,
            port,
            "TLS 1.3",
            ClientCertState::NotRequested,
            "the handshake finished with no request for a client certificate",
        ),
        Some(CertRequest {
            no_usable_scheme: true,
            ..
        }) => MtlsReport::without_request(
            host,
            port,
            "TLS 1.3",
            ClientCertState::Requested,
            p.note
                .as_deref()
                .unwrap_or("the request lists no signature scheme TLS 1.3 allows"),
        ),
        Some(CertRequest {
            signature_schemes,
            authorities,
            authority_count,
            ..
        }) => {
            let names: Vec<&[u8]> = authorities.iter().map(Vec::as_slice).collect();
            let mut r = requested(host, port, "TLS 1.3", signature_schemes, &names, *authority_count);
            r.note.clone_from(&p.note);
            r
        }
    };
    r.addr = Some(p.addr);
    r
}

/// The report for a TLS 1.2-or-earlier version from the CertificateRequest body
/// the suite enumeration kept, if any.
pub fn from_legacy_flight(host: &str, port: u16, version: TlsVersion, body: Option<&[u8]>) -> MtlsReport {
    let name = version_name(version);
    let Some(body) = body else {
        return MtlsReport::without_request(
            host,
            port,
            name,
            ClientCertState::NotRequested,
            "the server's first flight has no request for a client certificate",
        );
    };
    let parsed = if version == TlsVersion::Tls12 {
        parse_certificate_request_tls12(host, port, body)
    } else {
        parse_certificate_request_tls10(host, port, name, body)
    };
    parsed.unwrap_or_else(|| {
        MtlsReport::without_request(
            host,
            port,
            name,
            ClientCertState::Requested,
            "the request could not be read",
        )
    })
}

/// The version as reports write it, such as `TLS 1.2`.
pub const fn version_name(v: TlsVersion) -> &'static str {
    match v {
        TlsVersion::Ssl3 => "SSL 3.0",
        TlsVersion::Tls10 => "TLS 1.0",
        TlsVersion::Tls11 => "TLS 1.1",
        TlsVersion::Tls12 => "TLS 1.2",
        TlsVersion::Tls13 => "TLS 1.3",
    }
}

/// Findings for one version's report. Nothing is found unless a request was seen
/// and read.
pub fn mtls_findings(r: &MtlsReport) -> Vec<Finding> {
    if !r.requested() || !r.parsed {
        return Vec::new();
    }
    let mut out = Vec::new();
    if r.accepts_weak_signature {
        let weak: Vec<String> = r
            .signature_schemes
            .iter()
            .filter(|s| s.contains("sha1") || s.contains("md5"))
            .map(|s| format!("{s} ({})", r.tls_version))
            .collect();
        out.push(Finding {
            control: "mtls.client.weak-sig-alg",
            severity: Severity::High,
            class: FindingClass::FixNow,
            evidence: EvidenceState::Offered,
            title: "Server asks for client certificates and accepts SHA-1 or MD5 client signatures".to_owned(),
            items: weak,
            fix: "Remove SHA-1 and MD5 from the client signature algorithms the server accepts, and turn off TLS 1.0 and 1.1.",
        });
    }
    if !r.offers_pq_signature {
        out.push(Finding {
            control: "mtls.client.no-pq-sig-alg",
            severity: Severity::Info,
            class: FindingClass::EcosystemBlocked,
            evidence: EvidenceState::Offered,
            title: "Client certificates can use no post-quantum signature".to_owned(),
            items: vec![format!("{}: {}", r.tls_version, r.signature_schemes.join(", "))],
            fix: "Track only. ML-DSA codes for TLS (0x0904 to 0x0906) come from draft-ietf-tls-mldsa, which is not a published RFC yet. Add ML-DSA when your TLS library and client CA support it.",
        });
    }
    if r.ca_count == 0 {
        out.push(Finding {
            control: "mtls.client.unconstrained-ca-list",
            severity: Severity::Info,
            class: FindingClass::FixNow,
            evidence: EvidenceState::Offered,
            title: "Server asks for client certificates but names no trusted CA".to_owned(),
            items: vec![r.tls_version.clone()],
            fix: "List the client CAs the server trusts in its certificate request, so clients send the right certificate. Check that the server trusts only those CAs.",
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    /// SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, UTF8String "Test CA" } } }
    const TEST_CA: [u8; 20] = [
        0x30, 0x12, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x07, b'T', b'e', b's', b't',
        b' ', b'C', b'A',
    ];

    fn controls(f: &[Finding]) -> Vec<&'static str> {
        f.iter().map(|f| f.control).collect()
    }

    #[test]
    fn parses_a_tls12_request_with_weak_schemes_and_a_ca_name() {
        // cert types: rsa_sign, ecdsa_sign. Schemes: rsa_pkcs1_sha1, ecdsa_secp256r1_sha256,
        // rsa_pss_rsae_sha256. One CA name.
        let mut body = vec![2, 1, 64, 0, 6, 0x02, 0x01, 0x04, 0x03, 0x08, 0x04, 0, 22, 0, 20];
        body.extend_from_slice(&TEST_CA);
        let Some(r) = parse_certificate_request_tls12("api.example.com", 443, &body) else {
            panic!("expected a TLS 1.2 request");
        };
        assert_eq!(r.state, ClientCertState::Requested);
        assert_eq!(r.tls_version, "TLS 1.2");
        assert_eq!(
            r.signature_schemes,
            ["rsa_pkcs1_sha1", "ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"]
        );
        assert_eq!(r.ca_count, 1);
        assert_eq!(r.ca_names, ["CN=Test CA"]);
        assert!(r.accepts_weak_signature);
        assert!(!r.offers_pq_signature);

        let f = mtls_findings(&r);
        assert_eq!(
            controls(&f),
            ["mtls.client.weak-sig-alg", "mtls.client.no-pq-sig-alg"]
        );
        assert_eq!(f[0].items, ["rsa_pkcs1_sha1 (TLS 1.2)"]);
        assert_eq!(f[0].class, FindingClass::FixNow);
        assert_eq!(f[1].severity, Severity::Info);
        assert_eq!(f[1].class, FindingClass::EcosystemBlocked);
    }

    #[test]
    fn parses_a_tls13_request_with_ml_dsa() {
        let mut body = vec![
            0, // context
            0, 38, // extensions
            0, 13, 0, 6, 0, 4, 0x09, 0x05, 0x04, 0x03, // signature_algorithms
            0, 47, 0, 24, 0, 22, 0, 20, // certificate_authorities, one name
        ];
        body.extend_from_slice(&TEST_CA);
        let Some(r) = parse_certificate_request_tls13("mtls.example.com", 8443, &body) else {
            panic!("expected a TLS 1.3 request");
        };
        assert_eq!(r.signature_schemes, ["mldsa65", "ecdsa_secp256r1_sha256"]);
        assert!(r.offers_pq_signature);
        assert!(!r.accepts_weak_signature);
        assert_eq!(r.ca_names, ["CN=Test CA"]);
        assert!(mtls_findings(&r).is_empty());
    }

    #[test]
    fn tls10_requests_always_mean_md5_and_sha1() {
        let r = from_legacy_flight("old.example.com", 443, TlsVersion::Tls10, Some(&[1, 1, 0, 0]));
        assert_eq!(r.tls_version, "TLS 1.0");
        assert!(r.accepts_weak_signature);
        let f = mtls_findings(&r);
        assert_eq!(
            controls(&f),
            [
                "mtls.client.weak-sig-alg",
                "mtls.client.no-pq-sig-alg",
                "mtls.client.unconstrained-ca-list"
            ]
        );
        assert_eq!(f[0].items, ["md5_sha1 (TLS 1.0)"]);
    }

    #[test]
    fn malformed_requests_are_rejected() {
        assert!(parse_certificate_request_tls12("h", 443, &[]).is_none());
        assert!(parse_certificate_request_tls12("h", 443, &[1, 1, 0, 3, 4, 3, 0, 0, 0]).is_none());
        assert!(parse_certificate_request_tls12("h", 443, &[1, 1, 0, 2, 4, 3, 0, 4, 0, 0, 0, 0]).is_none());
        assert!(parse_certificate_request_tls13("h", 443, &[0, 0, 9, 0, 13]).is_none());
        // A request that cannot be read is still a request, with nothing found.
        let r = from_legacy_flight("h", 443, TlsVersion::Tls12, Some(&[9]));
        assert_eq!(r.state, ClientCertState::Requested);
        assert!(!r.parsed);
        assert!(mtls_findings(&r).is_empty());
    }

    #[test]
    fn nothing_is_found_without_a_request() {
        let none = from_legacy_flight("h", 443, TlsVersion::Tls12, None);
        assert_eq!(none.state, ClientCertState::NotRequested);
        assert!(mtls_findings(&none).is_empty());
        let untested = MtlsReport::without_request("h", 443, "TLS 1.3", ClientCertState::NotTested, "failed");
        assert!(mtls_findings(&untested).is_empty());
    }

    #[test]
    fn a_tls13_probe_becomes_a_report() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);
        let p = ClientAuthProbe {
            addr,
            request: Some(CertRequest {
                signature_schemes: vec![0x0403, 0x0804],
                authorities: vec![TEST_CA.to_vec()],
                authority_count: 1,
                no_usable_scheme: false,
            }),
            note: Some("handshake ended after the request: certificate required".to_owned()),
        };
        let r = from_tls13_probe("h", 443, &p);
        assert_eq!(r.state, ClientCertState::Requested);
        assert_eq!(r.addr, Some(addr));
        assert_eq!(
            r.signature_schemes,
            ["ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"]
        );
        assert_eq!(r.ca_names, ["CN=Test CA"]);
        assert_eq!(controls(&mtls_findings(&r)), ["mtls.client.no-pq-sig-alg"]);

        let quiet = from_tls13_probe(
            "h",
            443,
            &ClientAuthProbe {
                addr,
                request: None,
                note: None,
            },
        );
        assert_eq!(quiet.state, ClientCertState::NotRequested);

        let unusable = from_tls13_probe(
            "h",
            443,
            &ClientAuthProbe {
                addr,
                request: Some(CertRequest {
                    no_usable_scheme: true,
                    ..CertRequest::default()
                }),
                note: None,
            },
        );
        assert_eq!(unusable.state, ClientCertState::Requested);
        assert!(mtls_findings(&unusable).is_empty());
    }
}
