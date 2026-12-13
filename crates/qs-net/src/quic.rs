//! QUIC version probe.
//!
//! Sends one 1200-byte long-header packet with a reserved version
//! (RFC 9000 section 15, `0x?a?a?a?a`), through `clarypt_egress`. A QUIC
//! server that does not support the version must answer with a Version
//! Negotiation packet listing the versions it does support (section 6), so
//! the reply proves which QUIC versions the server offers.
//!
//! The packet carries no TLS ClientHello. Key exchange, certificates and
//! everything else in the QUIC handshake are not assessed here.
//!
//! [`parse_alt_svc`] reads HTTP `Alt-Svc` values that advertise HTTP/3.

use std::net::SocketAddr;
use std::time::Duration;

use clarypt_core::{EvidenceState, FindingClass, Severity};
use clarypt_egress::{Policy, connect_udp};
use serde::{Deserialize, Serialize};

use crate::findings::Finding;

const PROBE_BYTES: usize = 1200;
/// A reserved version (RFC 9000 section 15): no server supports it.
const PROBE_VERSION: u32 = 0x1a2a_3a4a;
const PROBE_DCID: [u8; 8] = [0x43, 0x4c, 0x41, 0x52, 0x59, 0x50, 0x54, 0x01];
const PROBE_SCID: [u8; 8] = [0x43, 0x4c, 0x41, 0x52, 0x59, 0x50, 0x54, 0x02];
/// QUIC version 1 (RFC 9000).
pub const QUIC_V1: u32 = 0x0000_0001;
/// QUIC version 2 (RFC 9369).
pub const QUIC_V2: u32 = 0x6b33_43cf;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AltSvcEndpoint {
    pub protocol: String,
    pub port: Option<u16>,
    pub raw: String,
}

/// What the server's Version Negotiation reply proves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicReport {
    pub host: String,
    pub port: u16,
    pub address: Option<SocketAddr>,
    /// A valid Version Negotiation packet came back.
    pub answered: bool,
    /// Versions the server listed, in its order.
    pub versions: Vec<u32>,
    pub supports_v1: bool,
    pub supports_v2: bool,
    /// The server listed draft versions and neither v1 nor v2.
    pub draft_only: bool,
    pub detail: Option<String>,
}

/// Parse HTTP `Alt-Svc` header values (`h3=":443"; ma=86400, h3-29=":8443"`).
pub fn parse_alt_svc(header: &str) -> Vec<AltSvcEndpoint> {
    let mut out = Vec::new();
    for entry in header.split(',') {
        let first = entry.split(';').next().unwrap_or("").trim();
        let Some((proto, addr)) = first.split_once('=') else {
            continue;
        };
        let proto = proto.trim().to_ascii_lowercase();
        if proto.is_empty() {
            continue;
        }
        let cleaned = addr.trim().trim_matches('"');
        let port = cleaned.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok());
        out.push(AltSvcEndpoint {
            protocol: proto,
            port,
            raw: first.to_owned(),
        });
    }
    out
}

/// A 1200-byte long-header packet with the reserved probe version.
pub fn build_probe(dcid: [u8; 8], scid: [u8; 8]) -> [u8; PROBE_BYTES] {
    let mut pkt = [0u8; PROBE_BYTES];
    // Long header form and fixed bit; the rest is version specific.
    pkt[0] = 0xC0;
    pkt[1..5].copy_from_slice(&PROBE_VERSION.to_be_bytes());
    pkt[5] = 8;
    pkt[6..14].copy_from_slice(&dcid);
    pkt[14] = 8;
    pkt[15..23].copy_from_slice(&scid);
    pkt
}

/// The versions in a Version Negotiation packet sent in answer to our probe:
/// its Destination Connection ID must be our Source Connection ID and its
/// Source Connection ID our Destination Connection ID (RFC 9000 section 17.2.1).
/// `None` for anything else.
pub fn parse_version_negotiation(buf: &[u8], dcid: &[u8], scid: &[u8]) -> Option<Vec<u32>> {
    if buf.len() < 7 || (buf[0] & 0x80) == 0 {
        return None;
    }
    if u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) != 0 {
        return None;
    }
    let dcid_len = usize::from(buf[5]);
    let reply_dcid = buf.get(6..6 + dcid_len)?;
    let scid_len = usize::from(*buf.get(6 + dcid_len)?);
    let start = 7 + dcid_len;
    let reply_scid = buf.get(start..start + scid_len)?;
    if reply_dcid != scid || reply_scid != dcid {
        return None;
    }
    let list = buf.get(start + scid_len..)?;
    if list.is_empty() || list.len() % 4 != 0 {
        return None;
    }
    Some(
        list.as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_be_bytes(*c))
            .collect(),
    )
}

/// An IETF draft version (`0xff0000xx`).
pub fn is_draft(v: u32) -> bool {
    (0xFF00_0000..=0xFF00_00FF).contains(&v)
}

/// Fill in what a list of offered versions proves.
fn record_versions(report: &mut QuicReport, versions: Vec<u32>) {
    report.answered = true;
    report.supports_v1 = versions.contains(&QUIC_V1);
    report.supports_v2 = versions.contains(&QUIC_V2);
    report.draft_only = !report.supports_v1 && !report.supports_v2 && versions.iter().any(|v| is_draft(*v));
    report.versions = versions;
}

/// Send one probe to `host:port` through the egress policy and read the reply.
pub async fn probe_quic(host: &str, port: u16, policy: &Policy) -> QuicReport {
    let mut report = QuicReport {
        host: host.to_owned(),
        port,
        address: None,
        answered: false,
        versions: Vec::new(),
        supports_v1: false,
        supports_v2: false,
        draft_only: false,
        detail: None,
    };

    let (sock, addr) = match connect_udp(policy, host, port).await {
        Ok(s) => s,
        Err(e) => {
            report.detail = Some(e.to_string());
            return report;
        }
    };
    report.address = Some(addr);

    if let Err(e) = sock.send(&build_probe(PROBE_DCID, PROBE_SCID)).await {
        report.detail = Some(format!("UDP send failed: {e}"));
        return report;
    }

    let mut recv = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        match tokio::time::timeout_at(deadline, sock.recv(&mut recv)).await {
            Ok(Ok(n)) => {
                if let Some(versions) = parse_version_negotiation(&recv[..n], &PROBE_DCID, &PROBE_SCID) {
                    record_versions(&mut report, versions);
                    return report;
                }
                // Not an answer to our probe: keep waiting until the deadline.
                report.detail =
                    Some("a reply came that was not a QUIC Version Negotiation packet".to_owned());
            }
            Ok(Err(e)) => {
                report.detail = Some(format!("UDP receive error: {e}"));
                return report;
            }
            Err(_) => {
                if report.detail.is_none() {
                    report.detail = Some("no QUIC Version Negotiation reply within 2s".to_owned());
                }
                return report;
            }
        }
    }
}

/// Findings the reply proves. Only the version list is known: nothing is
/// said about TLS key exchange or certificates.
pub fn quic_findings(r: &QuicReport) -> Vec<Finding> {
    let mut out = Vec::new();
    if r.answered && r.draft_only {
        let listed: Vec<String> = r.versions.iter().map(|v| format!("0x{v:08x}")).collect();
        out.push(Finding {
            control: "quic.version.legacy-draft",
            severity: Severity::High,
            class: FindingClass::FixNow,
            evidence: EvidenceState::Offered,
            title: format!(
                "QUIC endpoint {}:{} only offers draft QUIC versions",
                r.host, r.port
            ),
            items: vec![format!("{}:{} offers {}", r.host, r.port, listed.join(", "))],
            fix: "Upgrade the HTTP/3 listener to RFC 9000 QUIC v1.",
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> QuicReport {
        QuicReport {
            host: "edge.example.com".to_owned(),
            port: 443,
            address: None,
            answered: false,
            versions: Vec::new(),
            supports_v1: false,
            supports_v2: false,
            draft_only: false,
            detail: None,
        }
    }

    /// A Version Negotiation packet answering our probe.
    fn vn(versions: &[u32]) -> Vec<u8> {
        let mut p = vec![0x80, 0, 0, 0, 0, 8];
        p.extend_from_slice(&PROBE_SCID);
        p.push(8);
        p.extend_from_slice(&PROBE_DCID);
        for v in versions {
            p.extend_from_slice(&v.to_be_bytes());
        }
        p
    }

    #[test]
    fn parses_alt_svc() {
        let alt = parse_alt_svc(r#"h3=":443"; ma=86400, h3-29=":8443""#);
        assert_eq!(alt.len(), 2);
        assert_eq!(alt[0].protocol, "h3");
        assert_eq!(alt[0].port, Some(443));
        assert_eq!(alt[1].protocol, "h3-29");
        assert_eq!(alt[1].port, Some(8443));
    }

    #[test]
    fn probe_uses_a_reserved_version() {
        let pkt = build_probe(PROBE_DCID, PROBE_SCID);
        assert_eq!(pkt.len(), 1200);
        let v = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
        assert_eq!(v & 0x0f0f_0f0f, 0x0a0a_0a0a);
        // Our own probe is not a Version Negotiation packet.
        assert_eq!(parse_version_negotiation(&pkt, &PROBE_DCID, &PROBE_SCID), None);
    }

    #[test]
    fn reads_version_negotiation() {
        let got = parse_version_negotiation(&vn(&[QUIC_V1, 0xff00_001d]), &PROBE_DCID, &PROBE_SCID);
        assert_eq!(got, Some(vec![QUIC_V1, 0xff00_001d]));
        // Connection IDs that do not match our probe: not our answer.
        let mut other = vn(&[QUIC_V1]);
        other[6] ^= 0xff;
        assert_eq!(parse_version_negotiation(&other, &PROBE_DCID, &PROBE_SCID), None);
        // A version list that is cut short.
        let mut short = vn(&[QUIC_V1]);
        short.pop();
        assert_eq!(parse_version_negotiation(&short, &PROBE_DCID, &PROBE_SCID), None);
        assert_eq!(
            parse_version_negotiation(&vn(&[]), &PROBE_DCID, &PROBE_SCID),
            None
        );
    }

    #[test]
    fn only_a_draft_only_list_is_a_finding() {
        let mut r = report();
        record_versions(&mut r, vec![0xff00_001d, 0xff00_001b]);
        let controls: Vec<_> = quic_findings(&r).iter().map(|f| f.control).collect();
        assert_eq!(controls, vec!["quic.version.legacy-draft"]);
        assert!(
            quic_findings(&r)
                .iter()
                .all(|f| f.evidence == EvidenceState::Offered)
        );

        for versions in [vec![QUIC_V1], vec![QUIC_V2, 0xff00_001d], vec![0x5a6a_7a8a]] {
            let mut r = report();
            record_versions(&mut r, versions);
            assert!(quic_findings(&r).is_empty());
        }
        // No reply proves nothing.
        assert!(quic_findings(&report()).is_empty());
    }
}
