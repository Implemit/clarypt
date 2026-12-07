//! Framework packs: when each framework an organisation follows wants a
//! finding fixed.
//!
//! Cryptography that is weak or broken today is due now under every
//! framework. Quantum-vulnerable key exchange and signatures are due by the
//! framework's own date. A framework with no date for them (PCI DSS) asks for
//! a yearly review of the cryptography in use instead. Controls that are not
//! a cryptography rule (mail transport policy, DNSSEC rollout) map to no framework.
//! Dates are the end of the year the framework names. `docs/frameworks.md`
//! lists the dates and their sources.

use serde::Serialize;

use crate::score::ScoreCategory;

/// Changes whenever a date or rule below changes.
pub const PACK_VERSION: &str = "2026-12";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Framework {
    pub id: &'static str,
    /// Last day to stop quantum-vulnerable key exchange.
    pub key_exchange_by: Option<&'static str>,
    /// Last day to stop quantum-vulnerable signatures and certificates.
    pub signatures_by: Option<&'static str>,
}

/// Same ids as `organizations.frameworks`.
pub const FRAMEWORKS: &[Framework] = &[
    // ASD ISM: stop traditional asymmetric cryptography by the end of 2030.
    Framework {
        id: "asd_ism",
        key_exchange_by: Some("2030-12-31"),
        signatures_by: Some("2030-12-31"),
    },
    // NIST IR 8547: 112-bit quantum-vulnerable algorithms deprecated after 2030, disallowed after 2035.
    Framework {
        id: "nist_ir_8547",
        key_exchange_by: Some("2030-12-31"),
        signatures_by: Some("2030-12-31"),
    },
    // CNSA 2.0: web servers, cloud services and networking use CNSA 2.0 algorithms only by 2033.
    Framework {
        id: "cnsa_2",
        key_exchange_by: Some("2033-12-31"),
        signatures_by: Some("2033-12-31"),
    },
    // NCSC: migration complete by 2035.
    Framework {
        id: "ncsc",
        key_exchange_by: Some("2035-12-31"),
        signatures_by: Some("2035-12-31"),
    },
    // EU coordinated roadmap: high-risk systems by the end of 2030.
    Framework {
        id: "eu_pqc",
        key_exchange_by: Some("2030-12-31"),
        signatures_by: Some("2030-12-31"),
    },
    // PCI DSS v4.0.1: strong cryptography now (4.2.1); review cipher suites and protocols yearly (12.3.3).
    Framework {
        id: "pci_dss_4",
        key_exchange_by: None,
        signatures_by: None,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Fix {
    /// Weak or broken today.
    Now,
    /// By the date in `by`.
    By,
    /// The framework sets no date; keep it in the yearly review.
    Review,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Due {
    pub framework: &'static str,
    pub fix: Fix,
    /// `YYYY-MM-DD`, for `Fix::By`.
    pub by: Option<&'static str>,
}

/// Parts of a control id that mean the cryptography is wrong today: weak or
/// small keys, broken or deprecated algorithms and protocols, certificates
/// that do not validate.
const WRONG_TODAY: &[&str] = &[
    "weak",
    "small-key",
    "broken",
    "dsa",
    "deprecated",
    "ssl3",
    "protocol.v1",
    "no-forward-secrecy",
    "expired",
    "invalid",
    "untrusted",
    "mismatch",
];

/// Parts of a control id that mean the cryptography is quantum-vulnerable.
const QUANTUM: &[&str] = &[
    "quantum-vulnerable",
    "no-pq",
    "pq-unconfirmed",
    "draft-only",
    "pq-not-preferred",
];

/// When one framework wants this finding fixed. `None` for an unknown
/// framework id or a control that is not a cryptography rule.
pub fn due_under(control: &str, framework: &str) -> Option<Due> {
    let f = FRAMEWORKS.iter().find(|f| f.id == framework)?;
    // Mail transport policy (MTA-STS, DANE, TLS-RPT) is not an algorithm rule.
    if control.starts_with("mail.") {
        return None;
    }
    let has = |words: &[&str]| words.iter().any(|w| control.contains(w));
    if has(WRONG_TODAY) {
        return Some(Due {
            framework: f.id,
            fix: Fix::Now,
            by: None,
        });
    }
    if !has(QUANTUM) {
        return None;
    }
    let by = if ScoreCategory::of_control(control) == ScoreCategory::FutureConfidentiality {
        f.key_exchange_by
    } else {
        f.signatures_by
    };
    Some(match by {
        Some(d) => Due {
            framework: f.id,
            fix: Fix::By,
            by: Some(d),
        },
        None => Due {
            framework: f.id,
            fix: Fix::Review,
            by: None,
        },
    })
}

/// When each of the organisation's frameworks wants this finding fixed, in the order given.
pub fn due(control: &str, frameworks: &[String]) -> Vec<Due> {
    frameworks.iter().filter_map(|f| due_under(control, f)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrong_today_is_due_now_everywhere() {
        for f in FRAMEWORKS {
            for c in [
                "tls.version.deprecated",
                "tls.version.ssl3",
                "tls.suite.broken",
                "tls.kex.weak-params",
                "tls.cert.expired",
                "tls.cert.weak-key",
                "ssh.hostkey.dsa",
                "ssh.protocol.v1",
                "dns.dnssec.small-key",
                "azure.keyvault.weak-key",
            ] {
                assert_eq!(due_under(c, f.id).map(|d| d.fix), Some(Fix::Now), "{c} {}", f.id);
            }
        }
    }

    #[test]
    fn quantum_vulnerable_takes_the_framework_date() {
        let d = due_under("tls.kex.no-pq", "asd_ism");
        assert_eq!(d.map(|d| (d.fix, d.by)), Some((Fix::By, Some("2030-12-31"))));
        let d = due_under("tls.kex.no-pq", "cnsa_2");
        assert_eq!(d.map(|d| d.by), Some(Some("2033-12-31")));
        let d = due_under("tls.cert.quantum-vulnerable", "ncsc");
        assert_eq!(d.map(|d| (d.fix, d.by)), Some((Fix::By, Some("2035-12-31"))));
        // Signatures outside the certificate controls still get a date, not "now".
        let d = due_under("saml.keys.quantum-vulnerable", "asd_ism");
        assert_eq!(d.map(|d| d.fix), Some(Fix::By));
        let d = due_under("dns.dnssec.quantum-vulnerable", "eu_pqc");
        assert_eq!(d.map(|d| d.fix), Some(Fix::By));
        let d = due_under("tls.kex.no-pq", "pci_dss_4");
        assert_eq!(d.map(|d| d.fix), Some(Fix::Review));
    }

    #[test]
    fn other_controls_and_frameworks_are_left_out() {
        let ids = vec!["asd_ism".to_owned(), "made_up".to_owned()];
        assert_eq!(due("tls.kex.no-pq", &ids).len(), 1);
        assert!(due("mail.tls-rpt.missing", &ids).is_empty());
        assert!(due("mail.dane.mismatch", &ids).is_empty());
        assert!(due("dns.dnssec.unsigned", &ids).is_empty());
        assert!(due("tls.kex.pq-hybrid", &ids).is_empty());
    }

    #[test]
    fn dates_are_iso_days() {
        for f in FRAMEWORKS {
            for d in [f.key_exchange_by, f.signatures_by].into_iter().flatten() {
                assert!(
                    d.len() == 10 && d.as_bytes()[4] == b'-' && d.as_bytes()[7] == b'-',
                    "{d}"
                );
            }
        }
    }
}
