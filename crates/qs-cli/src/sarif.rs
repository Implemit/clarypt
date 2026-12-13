//! SARIF 2.1.0 export for GitHub Code Scanning, GitLab SAST, and CI gates.

use std::collections::BTreeMap;

use clarypt_code::{CodeScan, PqState};
use clarypt_core::Severity;
use clarypt_core::policy::PolicyViolation;
use clarypt_net::Finding;
use serde_json::{Value, json};

const SARIF_SCHEMA: &str =
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";

fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn rule_entry(id: &str, short: &str, default_level: &str) -> Value {
    json!({
        "id": id,
        "name": id,
        "shortDescription": { "text": short },
        "defaultConfiguration": { "level": default_level },
        "properties": { "tags": ["cryptography", "post-quantum", "security"] }
    })
}

fn finish_sarif(rules: BTreeMap<String, Value>, results: Vec<Value>) -> Value {
    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Clarypt",
                    "informationUri": "https://clarypt.com",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules.into_values().collect::<Vec<_>>()
                }
            },
            "results": results
        }]
    })
}

/// Build a SARIF 2.1.0 document for a code + IaC scan and optional custom policy violations.
pub(crate) fn from_code(scan: &CodeScan, policy_violations: &[PolicyViolation]) -> Value {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::new();

    for u in &scan.uses {
        if u.level > 0 {
            continue;
        }
        let sev = match u.primitive.as_ref() {
            "block-cipher" | "stream-cipher" => Severity::High,
            "pke" | "key-agree" => Severity::Medium,
            _ => Severity::Low,
        };
        let level = sarif_level(sev);
        rules.entry(u.rule.clone()).or_insert_with(|| {
            rule_entry(
                &u.rule,
                &format!("Use of weak or quantum-vulnerable algorithm ({})", u.algorithm),
                level,
            )
        });
        results.push(json!({
            "ruleId": u.rule,
            "level": level,
            "message": { "text": format!("Uses {} ({}, {} rule).", u.algorithm, u.primitive, u.language) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": u.path },
                    "region": { "startLine": u.line.max(1) }
                }
            }]
        }));
    }

    for k in &scan.keys {
        let id = "code.private-key";
        rules
            .entry(id.into())
            .or_insert_with(|| rule_entry(id, "Private key committed in source control", "error"));
        results.push(json!({
            "ruleId": id,
            "level": "error",
            "message": { "text": format!("Private key header '{}' found in repository.", k.label) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": k.path },
                    "region": { "startLine": k.line.max(1) }
                }
            }]
        }));
    }

    for d in &scan.dependencies {
        if !matches!(d.state, PqState::Replace | PqState::Upgrade) {
            continue;
        }
        let id = if d.state == PqState::Replace {
            "code.library.no-pq"
        } else {
            "code.library.upgrade"
        };
        let level = if matches!(d.scope, clarypt_code::Scope::Dev | clarypt_code::Scope::Test) {
            "note"
        } else {
            "warning"
        };
        rules
            .entry(id.into())
            .or_insert_with(|| rule_entry(id, "Cryptography dependency lacks post-quantum support", level));
        let version = d.version.as_deref().unwrap_or("unspecified");
        let rec = d
            .pq_from
            .as_deref()
            .map(|v| format!(" Upgrade to {v} or later."))
            .unwrap_or_default();
        results.push(json!({
            "ruleId": id,
            "level": level,
            "message": { "text": format!("Dependency {} ({}) at version {version} needs post-quantum migration.{rec}", d.name, d.ecosystem.as_str()) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": d.path },
                    "region": { "startLine": d.line.unwrap_or(1).max(1) }
                }
            }]
        }));
    }

    for i in &scan.iac_findings {
        let level = sarif_level(i.severity);
        rules
            .entry(i.rule.to_string())
            .or_insert_with(|| rule_entry(&i.rule, &i.message, level));
        results.push(json!({
            "ruleId": i.rule,
            "level": level,
            "message": { "text": format!("{} Recommended: {}.", i.message, i.recommended) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": i.path },
                    "region": { "startLine": i.line.max(1) }
                }
            }]
        }));
    }

    for v in policy_violations {
        let id = format!("policy.{}", v.rule);
        let level = sarif_level(v.severity);
        rules
            .entry(id.clone())
            .or_insert_with(|| rule_entry(&id, "Custom policy violation", level));
        results.push(json!({
            "ruleId": id,
            "level": level,
            "message": { "text": v.message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": v.target }
                }
            }]
        }));
    }

    finish_sarif(rules, results)
}

/// Build a SARIF 2.1.0 document for endpoint scan findings.
pub(crate) fn from_findings(target: &str, findings: &[Finding]) -> Value {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::new();
    for f in findings {
        let level = sarif_level(f.severity);
        rules
            .entry(f.control.to_owned())
            .or_insert_with(|| rule_entry(f.control, &f.title, level));
        let detail = if f.items.is_empty() {
            f.title.clone()
        } else {
            format!("{}: {}", f.title, f.items.join(", "))
        };
        results.push(json!({
            "ruleId": f.control,
            "level": level,
            "message": { "text": format!("{detail}. Fix: {}", f.fix) },
            "locations": [{
                "logicalLocations": [{
                    "name": target,
                    "kind": "endpoint"
                }]
            }]
        }));
    }
    finish_sarif(rules, results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clarypt_code::{IacFinding, IacKind, KeyInCode};

    #[test]
    fn generates_valid_sarif_2_1_0_for_code_and_iac() {
        let scan = CodeScan {
            keys: vec![KeyInCode {
                path: "certs/dev.pem".into(),
                line: 1,
                label: "RSA PRIVATE KEY".into(),
            }],
            iac_findings: vec![IacFinding {
                rule: "tf-elb-legacy-protocol".into(),
                control: "iac.tls.legacy-protocol".into(),
                severity: Severity::High,
                kind: IacKind::Terraform,
                path: "infra/lb.tf".into(),
                line: 12,
                message:
                    "Load balancer TLS policy ELBSecurityPolicy-2016-08 allows deprecated TLS 1.0 or 1.1."
                        .into(),
                current: "ELBSecurityPolicy-2016-08".into(),
                recommended: "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09".into(),
                fix: None,
            }],
            ..Default::default()
        };
        let doc = from_code(&scan, &[]);
        assert_eq!(doc["version"], "2.1.0");
        assert_eq!(doc["runs"][0]["tool"]["driver"]["name"], "Clarypt");
        let results = doc["runs"][0]["results"]
            .as_array()
            .unwrap_or_else(|| panic!("results"));
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["ruleId"], "code.private-key");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[1]["ruleId"], "tf-elb-legacy-protocol");
        assert_eq!(
            results[1]["locations"][0]["physicalLocation"]["region"]["startLine"],
            12
        );
    }
}
