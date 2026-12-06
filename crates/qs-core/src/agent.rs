//! What the agent and the server agree on: request shapes and how a request is
//! signed.
//!
//! The agent makes an Ed25519 key pair on its machine and sends only the public
//! key when it enrols. Every later request carries three headers: the agent's
//! id, the signing time in milliseconds since 1970, and an Ed25519 signature
//! over [`signing_message`]. The server refuses a request signed more than
//! [`MAX_SKEW_MS`] away from its clock, or not newer than the last one it
//! accepted from that agent.

use serde::{Deserialize, Serialize};

pub const HEADER_AGENT: &str = "x-clarypt-agent-id";
pub const HEADER_TIME: &str = "x-clarypt-time";
pub const HEADER_SIGNATURE: &str = "x-clarypt-signature";

/// How far a signing time may be from the server's clock.
pub const MAX_SKEW_MS: i64 = 5 * 60 * 1000;

/// The path an agent enrols at. It is not signed: the enrolment token proves it.
pub const PATH_ENROL: &str = "/v1/agent/enrol";
/// The signed path an agent reports in at.
pub const PATH_HEARTBEAT: &str = "/v1/agent/heartbeat";
/// The signed path an agent sends its machine's CBOM to.
pub const PATH_REPORT: &str = "/v1/agent/report";
/// The signed path an agent sends one internal endpoint's probe result to.
pub const PATH_PROBE: &str = "/v1/agent/probe";
/// The signed path an agent calls when it has tried every endpoint on its list.
pub const PATH_SWEEP_DONE: &str = "/v1/agent/sweep-done";

const DOMAIN: &str = "clarypt-agent-request-v1";

/// The bytes an agent signs for one request. `path` includes any query string,
/// and `body_sha256_hex` is the lowercase hex SHA-256 of the exact body bytes
/// (of nothing, for an empty body).
pub fn signing_message(method: &str, path: &str, signed_ms: i64, body_sha256_hex: &str) -> Vec<u8> {
    format!(
        "{DOMAIN}\n{}\n{path}\n{signed_ms}\n{body_sha256_hex}",
        method.to_ascii_uppercase()
    )
    .into_bytes()
}

/// What the machine is, as the agent reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Machine {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub version: String,
}

// No `deny_unknown_fields` here: serde does not support it with `flatten`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrolRequest {
    pub token: String,
    /// The raw 32-byte Ed25519 public key, base64url without padding.
    pub public_key: String,
    #[serde(flatten)]
    pub machine: Machine,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrolResponse {
    pub agent_id: String,
    /// Seconds between check-ins.
    pub interval_secs: u64,
}

pub type HeartbeatRequest = Machine;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    pub interval_secs: u64,
    /// The server wants a new report of what the machine holds.
    #[serde(default)]
    pub report_due: bool,
    /// The internal network to probe now, when a sweep is due.
    #[serde(default)]
    pub sweep: Option<Sweep>,
}

/// Addresses, ranges and names inside the agent's network, and the ports to
/// try on each. The agent checks the list again before it probes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sweep {
    pub targets: Vec<String>,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResponse {
    /// Open findings on the endpoint after this result.
    pub findings: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SweepDone {
    /// Endpoints tried and endpoints that answered.
    pub tried: usize,
    pub answered: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportResponse {
    /// Cryptographic entries kept from the report.
    pub entries: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_binds_every_part() {
        let a = signing_message("post", "/v1/agent/heartbeat", 1, "00");
        assert_eq!(
            a,
            b"clarypt-agent-request-v1\nPOST\n/v1/agent/heartbeat\n1\n00".to_vec()
        );
        assert_ne!(a, signing_message("POST", "/v1/agent/heartbeat", 2, "00"));
        assert_ne!(a, signing_message("POST", "/v1/agent/other", 1, "00"));
        assert_ne!(a, signing_message("POST", "/v1/agent/heartbeat", 1, "01"));
        assert_ne!(a, signing_message("GET", "/v1/agent/heartbeat", 1, "00"));
    }

    #[test]
    fn enrol_request_is_flat() {
        let body =
            r#"{"token":"t","public_key":"k","hostname":"h","os":"linux","arch":"x86_64","version":"1"}"#;
        let req: EnrolRequest = serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(req.machine.os, "linux");
    }
}
