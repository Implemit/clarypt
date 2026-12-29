//! Organisation-defined cryptographic policy rules and evaluation engine.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::finding::Severity;

/// Declarative cryptographic policy rules configured by an organisation or passed via `--policy`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyRules {
    /// Minimum allowed TLS version, e.g. `"1.2"` or `"1.3"`.
    pub min_tls_version: Option<String>,
    /// Require at least one post-quantum or hybrid key exchange group/algorithm.
    pub require_pq_kex: bool,
    /// Maximum allowed certificate validity period in days (`1..=825`).
    pub max_cert_lifetime_days: Option<u32>,
    /// Minimum RSA key size in bits (`2048`, `3072`, or `4096`).
    pub min_rsa_bits: Option<u32>,
    /// Minimum elliptic curve field size in bits (`256` or `384`).
    pub min_ec_bits: Option<u32>,
    /// Disallowed algorithm names (case-insensitive substring match).
    pub denied_algorithms: Vec<String>,
    /// Override severity by exact control ID or prefix (e.g. `"tls.kex."` -> `Critical`).
    pub severity_overrides: BTreeMap<String, Severity>,
}

impl PolicyRules {
    /// Validate policy rule bounds and limits.
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Some(v) = &self.min_tls_version
            && !matches!(v.as_str(), "1.2" | "1.3")
        {
            return Err("Minimum TLS version must be 1.2 or 1.3.");
        }
        if let Some(d) = self.max_cert_lifetime_days
            && !(1..=825).contains(&d)
        {
            return Err("Maximum certificate lifetime must be between 1 and 825 days.");
        }
        if let Some(bits) = self.min_rsa_bits
            && !matches!(bits, 2048 | 3072 | 4096)
        {
            return Err("Minimum RSA size must be 2048, 3072, or 4096 bits.");
        }
        if let Some(bits) = self.min_ec_bits
            && !matches!(bits, 256 | 384)
        {
            return Err("Minimum EC size must be 256 or 384 bits.");
        }
        if self.denied_algorithms.len() > 50 {
            return Err("List at most 50 denied algorithms.");
        }
        if self
            .denied_algorithms
            .iter()
            .any(|a| a.trim().is_empty() || a.chars().count() > 64)
        {
            return Err("Each denied algorithm must be 1 to 64 characters.");
        }
        if self.severity_overrides.len() > 50 {
            return Err("List at most 50 severity overrides.");
        }
        if self
            .severity_overrides
            .keys()
            .any(|k| k.trim().is_empty() || k.chars().count() > 100)
        {
            return Err("Each severity override rule must be 1 to 100 characters.");
        }
        Ok(())
    }

    /// Resolve an overridden severity for `control`, if any rule matches.
    pub fn override_for(&self, control: &str) -> Option<Severity> {
        if let Some(s) = self.severity_overrides.get(control) {
            return Some(*s);
        }
        self.severity_overrides
            .iter()
            .filter(|(k, _)| control.starts_with(k.as_str()))
            .max_by_key(|(k, _)| k.len())
            .map(|(_, s)| *s)
    }
}

/// Asset posture inputs evaluated against [`PolicyRules`].
#[derive(Debug, Clone, Default)]
pub struct EvalAsset {
    pub id: String,
    pub name: String,
    pub tls_versions: Vec<String>,
    pub has_pq_kex: Option<bool>,
    pub cert_lifetime_days: Option<u32>,
    pub rsa_bits: Vec<u32>,
    pub ec_bits: Vec<u32>,
    pub algorithms: Vec<String>,
}

/// Open finding evaluated against [`PolicyRules`] severity overrides.
#[derive(Debug, Clone)]
pub struct EvalFinding {
    pub id: String,
    /// The asset it was found on, where the caller has one.
    pub asset_id: Option<String>,
    pub asset_name: String,
    pub control: String,
    pub title: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub rule: String,
    pub target: String,
    pub asset_id: Option<String>,
    pub control: Option<String>,
    pub severity: Severity,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerdict {
    pub passed: bool,
    pub checked_assets: usize,
    pub checked_findings: usize,
    pub violations: Vec<PolicyViolation>,
}

fn tls_below(version: &str, min: &str) -> bool {
    let rank = |s: &str| match s {
        "TLS 1.3" | "Tls13" | "1.3" => 13,
        "TLS 1.2" | "Tls12" | "1.2" => 12,
        "TLS 1.1" | "Tls11" | "1.1" => 11,
        "TLS 1.0" | "Tls10" | "1.0" => 10,
        _ => 0,
    };
    let r = rank(version);
    r > 0 && r < rank(min)
}

/// A severity level as a word in a sentence.
fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

/// Evaluate an organisation's posture against `rules`.
pub fn evaluate(rules: &PolicyRules, assets: &[EvalAsset], findings: &[EvalFinding]) -> PolicyVerdict {
    let mut violations = Vec::new();

    for asset in assets {
        if let Some(min_v) = &rules.min_tls_version {
            for v in &asset.tls_versions {
                if tls_below(v, min_v) {
                    violations.push(PolicyViolation {
                        rule: "min_tls_version".into(),
                        target: asset.name.clone(),
                        asset_id: Some(asset.id.clone()),
                        control: Some("tls.version.deprecated".into()),
                        severity: rules
                            .override_for("tls.version.deprecated")
                            .unwrap_or(Severity::High),
                        message: format!("Offers {v}, below policy minimum TLS {min_v}."),
                    });
                }
            }
        }

        if rules.require_pq_kex && asset.has_pq_kex == Some(false) {
            violations.push(PolicyViolation {
                rule: "require_pq_kex".into(),
                target: asset.name.clone(),
                asset_id: Some(asset.id.clone()),
                control: Some("tls.kex.no-pq".into()),
                severity: rules.override_for("tls.kex.no-pq").unwrap_or(Severity::Medium),
                message: "No post-quantum or hybrid key exchange confirmed.".into(),
            });
        }

        if let (Some(max_days), Some(days)) = (rules.max_cert_lifetime_days, asset.cert_lifetime_days)
            && days > max_days
        {
            violations.push(PolicyViolation {
                rule: "max_cert_lifetime_days".into(),
                target: asset.name.clone(),
                asset_id: Some(asset.id.clone()),
                control: Some("tls.cert.long-lifetime".into()),
                severity: rules
                    .override_for("tls.cert.long-lifetime")
                    .unwrap_or(Severity::Medium),
                message: format!("Certificate validity of {days} days exceeds {max_days}-day limit."),
            });
        }

        if let Some(min_rsa) = rules.min_rsa_bits
            && let Some(smallest) = asset.rsa_bits.iter().copied().filter(|b| *b < min_rsa).min()
        {
            violations.push(PolicyViolation {
                rule: "min_rsa_bits".into(),
                target: asset.name.clone(),
                asset_id: Some(asset.id.clone()),
                control: Some("tls.cert.weak-key".into()),
                severity: rules.override_for("tls.cert.weak-key").unwrap_or(Severity::High),
                message: format!("Uses {smallest}-bit RSA, below {min_rsa}-bit policy minimum."),
            });
        }

        if let Some(min_ec) = rules.min_ec_bits
            && let Some(smallest) = asset.ec_bits.iter().copied().filter(|b| *b < min_ec).min()
        {
            violations.push(PolicyViolation {
                rule: "min_ec_bits".into(),
                target: asset.name.clone(),
                asset_id: Some(asset.id.clone()),
                control: Some("tls.cert.weak-key".into()),
                severity: rules
                    .override_for("tls.cert.weak-key")
                    .unwrap_or(Severity::Medium),
                message: format!("Uses {smallest}-bit EC key, below {min_ec}-bit policy minimum."),
            });
        }

        for denied in &rules.denied_algorithms {
            let needle = denied.trim().to_ascii_lowercase();
            if needle.is_empty() {
                continue;
            }
            if let Some(found) = asset
                .algorithms
                .iter()
                .find(|a| a.to_ascii_lowercase().contains(&needle))
            {
                violations.push(PolicyViolation {
                    rule: format!("denied_algorithm:{denied}"),
                    target: asset.name.clone(),
                    asset_id: Some(asset.id.clone()),
                    control: None,
                    severity: Severity::High,
                    message: format!("Uses {found}, which this policy does not allow."),
                });
            }
        }
    }

    if !rules.severity_overrides.is_empty() {
        for f in findings {
            if let Some(sev) = rules.override_for(&f.control)
                && sev >= Severity::High
                && f.severity < sev
            {
                violations.push(PolicyViolation {
                    rule: "severity_override".into(),
                    target: f.asset_name.clone(),
                    asset_id: f.asset_id.clone(),
                    control: Some(f.control.clone()),
                    severity: sev,
                    message: format!(
                        "{}. Clarypt rates it {}. This policy rates it {}.",
                        f.title.trim_end_matches('.'),
                        level(f.severity),
                        level(sev)
                    ),
                });
            }
        }
    }

    PolicyVerdict {
        passed: violations.is_empty(),
        checked_assets: assets.len(),
        checked_findings: findings.len(),
        violations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_policy_bounds() {
        let mut r = PolicyRules {
            min_tls_version: Some("1.3".into()),
            max_cert_lifetime_days: Some(47),
            min_rsa_bits: Some(3072),
            min_ec_bits: Some(256),
            denied_algorithms: vec!["RC4".into(), "SHA-1".into()],
            ..PolicyRules::default()
        };
        assert!(r.validate().is_ok());

        r.min_tls_version = Some("1.1".into());
        assert!(r.validate().is_err());
        r.min_tls_version = Some("1.2".into());
        r.max_cert_lifetime_days = Some(900);
        assert!(r.validate().is_err());
        r.max_cert_lifetime_days = Some(47);
        r.min_rsa_bits = Some(1024);
        assert!(r.validate().is_err());
    }

    #[test]
    fn an_override_violation_says_both_ratings_in_plain_words() {
        let mut overrides = BTreeMap::new();
        overrides.insert("mail.tls.not-enforced".into(), Severity::High);
        let rules = PolicyRules {
            severity_overrides: overrides,
            ..PolicyRules::default()
        };
        let finding = EvalFinding {
            id: "f1".into(),
            asset_id: Some("a1".into()),
            asset_name: "mail.example.com".into(),
            control: "mail.tls.not-enforced".into(),
            title: "Email to this domain can be sent without encryption".into(),
            severity: Severity::Medium,
        };
        let v = evaluate(&rules, &[], &[finding]);
        assert_eq!(v.violations.len(), 1);
        assert_eq!(v.violations[0].asset_id.as_deref(), Some("a1"));
        assert_eq!(
            v.violations[0].message,
            "Email to this domain can be sent without encryption. Clarypt rates it medium. \
             This policy rates it high."
        );
    }

    #[test]
    fn evaluates_all_rule_kinds_and_overrides() {
        let mut overrides = BTreeMap::new();
        overrides.insert("tls.kex.".into(), Severity::Critical);
        let rules = PolicyRules {
            min_tls_version: Some("1.3".into()),
            require_pq_kex: true,
            max_cert_lifetime_days: Some(47),
            min_rsa_bits: Some(3072),
            min_ec_bits: Some(256),
            denied_algorithms: vec!["SHA-1".into()],
            severity_overrides: overrides,
        };
        let asset = EvalAsset {
            id: "a1".into(),
            name: "app.example.com:443".into(),
            tls_versions: vec!["TLS 1.2".into(), "TLS 1.3".into()],
            has_pq_kex: Some(false),
            cert_lifetime_days: Some(90),
            rsa_bits: vec![2048],
            ec_bits: vec![224],
            algorithms: vec!["RSA-SHA-1".into()],
        };
        let finding = EvalFinding {
            id: "f1".into(),
            asset_id: Some("a1".into()),
            asset_name: "app.example.com:443".into(),
            control: "tls.kex.no-pq".into(),
            title: "No post-quantum key exchange".into(),
            severity: Severity::Medium,
        };
        let v = evaluate(&rules, &[asset], &[finding]);
        assert!(!v.passed);
        assert!(v.violations.iter().any(|x| x.rule == "min_tls_version"));
        assert!(
            v.violations
                .iter()
                .any(|x| { x.rule == "require_pq_kex" && x.severity == Severity::Critical })
        );
        assert!(v.violations.iter().any(|x| x.rule == "max_cert_lifetime_days"));
        assert!(v.violations.iter().any(|x| x.rule == "min_rsa_bits"));
        assert!(v.violations.iter().any(|x| x.rule == "min_ec_bits"));
        assert!(v.violations.iter().any(|x| x.rule == "denied_algorithm:SHA-1"));
        assert!(v.violations.iter().any(|x| x.rule == "severity_override"));
    }
}
