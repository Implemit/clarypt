//! Findings from scan evidence.
//!
//! Wording is fixed here and reviewed like code: no generated prose. Each
//! finding names its control so retests compare like with like, carries the
//! evidence state it rests on, and lists the exact items found.

mod protocols;
mod ssh;
mod tls;

use clarypt_core::{EvidenceState, FindingClass, Severity};
use serde::Serialize;

pub use protocols::{
    dnssec_findings, hsts_findings, ike_findings, mail_findings, oidc_findings, saml_findings,
};
pub use ssh::ssh_findings;
pub use tls::{legs_findings, tls_findings};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Stable control id, e.g. `tls.kex.no-pq`.
    pub control: &'static str,
    pub severity: Severity,
    pub class: FindingClass,
    pub evidence: EvidenceState,
    pub title: String,
    /// The items found, one per line.
    pub items: Vec<String>,
    pub fix: &'static str,
}

pub(super) fn finding(
    control: &'static str,
    severity: Severity,
    class: FindingClass,
    evidence: EvidenceState,
    title: impl Into<String>,
    items: Vec<String>,
    fix: &'static str,
) -> Finding {
    Finding {
        control,
        severity,
        class,
        evidence,
        title: title.into(),
        items,
        fix,
    }
}

pub(super) fn push_unique(v: &mut Vec<String>, item: &str) {
    if !v.iter().any(|x| x == item) {
        v.push(item.to_owned());
    }
}

/// Highest severity first, then by control.
pub fn sort(findings: &mut [Finding]) {
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.control.cmp(b.control)));
}
