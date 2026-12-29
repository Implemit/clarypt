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
/// The signed path an agent sends the projects of a GitLab in its network to.
pub const PATH_CODE_SYNC: &str = "/v1/agent/code/sync";
/// The signed path an agent sends one project's scan result to.
pub const PATH_CODE_RESULT: &str = "/v1/agent/code/result";
/// The signed path an agent gives its next public key at. The key is used
/// from the first request signed with it.
pub const PATH_KEY: &str = "/v1/agent/key";
/// The signed path an agent calls when it is removed from its machine.
pub const PATH_LEAVE: &str = "/v1/agent/leave";
/// The signed path an agent sends Kubernetes cluster cryptography discovery to.
pub const PATH_K8S: &str = "/v1/agent/k8s";
/// The signed path an agent sends what it read from Active Directory
/// Certificate Services (AD CS) to.
pub const PATH_ADCS: &str = "/v1/agent/adcs";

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
    /// Reported by the running worker only. Absence is not an opt-out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update: Option<bool>,
    /// The machine's own IP addresses, so one that another agent also finds on the
    /// network counts once. Sent with a check-in, never at enrolment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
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
    /// The server wants the GitLab the agent reads listed again, when it
    /// reads one.
    #[serde(default)]
    pub code_due: bool,
    /// The agent's key is old: make a new one and send it to [`PATH_KEY`].
    #[serde(default)]
    pub rotate_key: bool,
    /// An administrator has scheduled a built-in local check on this machine.
    #[serde(default)]
    pub local_checks: bool,
}

/// The agent's next public key: 32 bytes, base64url without padding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRequest {
    pub public_key: String,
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

/// One project of a GitLab inside the agent's network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeRepo {
    /// GitLab's project id.
    pub id: i64,
    pub full_name: String,
    pub default_branch: Option<String>,
    pub private: bool,
    pub archived: bool,
    pub size_kb: i64,
    /// The commit the default branch points at, when it was read.
    pub head: Option<String>,
}

/// What the agent's GitLab lists. The token stays with the agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeSync {
    /// `https://host[:port]`.
    pub base_url: String,
    /// The user the token belongs to.
    pub account: Option<String>,
    /// False when the list was cut short.
    pub complete: bool,
    pub repos: Vec<CodeRepo>,
    /// Why GitLab could not be read. The list is empty then.
    pub error: Option<String>,
    /// Someone has just connected this GitLab at the computer itself, so it is read again even if
    /// it was disconnected in Clarypt before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub connect: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeSyncResponse {
    /// Project ids to download and scan now, at the head sent.
    pub scan: Vec<i64>,
}

/// One project's scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeResult {
    pub base_url: String,
    /// GitLab's project id.
    pub id: i64,
    /// The commit scanned.
    pub sha: String,
    pub outcome: CodeOutcome,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CodeOutcome {
    Done {
        /// The code scanner's result, paths relative to the project.
        scan: serde_json::Value,
        /// Files left out of the archive for size, and entries that were not
        /// plain files.
        too_large: u64,
        skipped: u64,
        /// A cap was reached unpacking the archive.
        limit_reached: bool,
    },
    Failed {
        message: String,
    },
}

/// One cryptographic finding detected by the agent inside a Kubernetes cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sFindingInput {
    pub control: String,
    pub severity: crate::finding::Severity,
    pub title: String,
    #[serde(default)]
    pub items: Vec<String>,
    pub fix: String,
}

/// One Kubernetes resource carrying TLS, certificate, issuer, or mTLS posture metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sResourceInput {
    pub cluster: String,
    pub namespace: Option<String>,
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub details: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub findings: Vec<K8sFindingInput>,
}

/// Batch of Kubernetes cluster cryptography resources discovered by one agent pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sReport {
    pub cluster: String,
    #[serde(default)]
    pub resources: Vec<K8sResourceInput>,
    /// The machines the cluster runs on. `None` when its role does not let the agent list them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes: Option<Vec<K8sNode>>,
}

/// One machine of a Kubernetes cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sNode {
    pub name: String,
    #[serde(default)]
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sReportResponse {
    pub resources: usize,
    pub findings: usize,
}

/// One enterprise certification authority as an agent read it from Active
/// Directory (a `pKIEnrollmentService` object and its `cACertificate`). The
/// first four fields are also what a hand-made AD CS snapshot gives.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdcsCa {
    pub name: String,
    /// `RSA`, `ECDSA_P256`, `DSA` and so on; empty when not known.
    pub key_algorithm: String,
    /// 0 when not known.
    pub key_bits: u32,
    /// The hash in the CA certificate's own signature, such as `sha256`.
    pub signature_hash: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub dns_host_name: Option<String>,
    /// Whether the CA certificate signs itself (a root).
    #[serde(default)]
    pub self_signed: Option<bool>,
    /// End of the CA certificate's validity, RFC 3339.
    #[serde(default)]
    pub not_after: Option<String>,
    /// The templates this CA issues from (`certificateTemplates`).
    #[serde(default)]
    pub templates: Vec<String>,
}

/// One certificate template as an agent read it from Active Directory. The
/// first five fields are also what a hand-made AD CS snapshot gives.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdcsTemplate {
    pub name: String,
    /// `RSA`, `ECDSA_P256`, `DSA` and so on; empty when not known.
    pub key_algorithm: String,
    /// `msPKI-Minimal-Key-Size`; 0 when not known.
    pub minimum_key_size: u32,
    /// `pKIExpirationPeriod` in days; 0 when not known.
    pub validity_days: u32,
    /// The hash clients sign requests with (`msPKI-Hash-Algorithm`, schema
    /// version 3 and later); empty when the template does not set one.
    pub hash_algorithm: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub oid: Option<String>,
    #[serde(default)]
    pub schema_version: u32,
    /// Where the key algorithm came from: `cng` (schema 3 and later) or
    /// `csp` (the legacy providers in `pKIDefaultCSPs`).
    #[serde(default)]
    pub key_algorithm_source: Option<String>,
    #[serde(default)]
    pub extended_key_usages: Vec<String>,
    /// `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` in `msPKI-Certificate-Name-Flag`.
    #[serde(default)]
    pub enrollee_supplies_subject: bool,
    /// `CT_FLAG_PEND_ALL_REQUESTS` in `msPKI-Enrollment-Flag`.
    #[serde(default)]
    pub manager_approval: bool,
    /// `msPKI-RA-Signature`.
    #[serde(default)]
    pub authorized_signatures: u32,
    /// Whether an enterprise CA issues from it. `None` when not known.
    #[serde(default)]
    pub published: Option<bool>,
}

/// What one agent pass read from the AD CS objects of one forest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdcsReport {
    /// DNS name of the forest root domain, such as `corp.example.com`.
    pub forest: String,
    /// The domain controller the agent read from.
    pub server: String,
    /// False when a search stopped early, so absent items prove nothing.
    pub complete: bool,
    #[serde(default)]
    pub cas: Vec<AdcsCa>,
    #[serde(default)]
    pub templates: Vec<AdcsTemplate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdcsReportResponse {
    pub resources: usize,
    pub findings: usize,
}

/// Sent to [`PATH_K8S`] and [`PATH_ADCS`] in place of a report when the read failed. The server keeps
/// what the last report said and shows why there is no newer one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadFailed {
    /// One of [`FAULTS`].
    pub error: String,
    /// AD CS: the domain or domain controller the agent was told to read. It names a forest that
    /// was never read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// Why a data source could not be read, as a code the app explains in words. What the source itself
/// answered never travels: it can hold addresses, names and secrets.
pub type Fault = &'static str;

/// The codes, in the order they happen on the way in.
pub const FAULTS: [Fault; 14] = [
    "address",     // nothing has that name
    "connect",     // nothing answers there
    "certificate", // it answers, but its certificate is not trusted
    "signin",      // the name, password, key or token was refused
    "permission",  // signed in, but not allowed to read this
    "missing",     // the selected device, database, image or account is not there
    "empty",       // read, and there is nothing in it yet
    "limit",       // the source asked us to slow down
    "setup",       // something has to be turned on first, there or here
    "read",        // an answer nobody expected
    "invalid",     // read, but the records do not fit
    "old",         // the saved file is from more than 90 days ago
    "timeout",
    "runtime", // the program that reads it did not start
];

/// The known code that `code` spells.
#[must_use]
pub fn fault(code: &str) -> Option<Fault> {
    FAULTS.into_iter().find(|f| *f == code)
}

/// A name a data source reports for a machine, key or file. Whatever people call their devices is
/// fine ("Dana’s MacBook", "LAPTOP_01"). An address with a scheme, a key block, `..` and characters
/// nobody can see are not, so a pasted file or key is never taken for a name.
#[must_use]
pub fn reported_name(s: &str) -> bool {
    !s.is_empty()
        && s.trim() == s
        && s.chars().count() <= 180
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(c, '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
        && !["://", "-----", ".."].iter().any(|x| s.contains(x))
}

#[test]
fn reported_names_are_the_names_people_use() {
    for name in [
        "LAPTOP_01",
        "Dana’s MacBook Pro",
        "Café till #2",
        "R&D build",
        "arn:aws:kms:x:1:key/2",
    ] {
        assert!(reported_name(name), "{name}");
    }
    for bad in [
        "",
        " a",
        "a\nb",
        "a\u{202e}b",
        "https://a.example",
        "-----BEGIN KEY-----",
        "../etc",
    ] {
        assert!(!reported_name(bad), "{bad:?}");
    }
    assert!(!reported_name(&"é".repeat(181)));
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
