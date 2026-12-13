//! What a code scan means for post-quantum readiness, as findings: one per
//! kind of problem, listing every place it was seen. Wording is fixed here and
//! reviewed like code.

use std::collections::BTreeSet;

use clarypt_core::{EvidenceState, FindingClass, Severity};
use clarypt_net::findings::Finding;

use crate::{CodeScan, Dependency, PqState, Scope};

/// Places listed in one finding; the rest are counted.
const ITEMS_MAX: usize = 100;

fn finding(
    control: &'static str,
    severity: Severity,
    class: FindingClass,
    title: String,
    items: Vec<String>,
    fix: &'static str,
) -> Finding {
    Finding {
        control,
        severity,
        class,
        // Written in the code: what the code asks for, not what ran.
        evidence: EvidenceState::Offered,
        title,
        items,
        fix,
    }
}

/// Sorted, one per line, at most [`ITEMS_MAX`] and a count of the rest.
fn listed(items: BTreeSet<String>) -> Vec<String> {
    let total = items.len();
    let mut out: Vec<String> = items.into_iter().take(ITEMS_MAX).collect();
    if total > ITEMS_MAX {
        out.push(format!("and {} more", total - ITEMS_MAX));
    }
    out
}

fn names(set: &BTreeSet<&str>) -> String {
    set.iter().copied().collect::<Vec<_>>().join(", ")
}

/// Algorithm uses matching `pick`, as a finding.
fn uses(
    scan: &CodeScan,
    pick: impl Fn(&str, u8) -> bool,
    make: impl Fn(String, Vec<String>) -> Finding,
) -> Option<Finding> {
    let mut algs = BTreeSet::new();
    let mut items = BTreeSet::new();
    for u in scan.uses.iter().filter(|u| pick(&u.primitive, u.level)) {
        algs.insert(u.algorithm.as_ref());
        items.insert(format!("{}:{} {}", u.path, u.line, u.algorithm));
    }
    (!algs.is_empty()).then(|| make(names(&algs), listed(items)))
}

fn libraries(
    scan: &CodeScan,
    state: PqState,
    make: impl Fn(String, Vec<String>, Severity) -> Finding,
) -> Option<Finding> {
    let found: Vec<&Dependency> = scan.dependencies.iter().filter(|d| d.state == state).collect();
    if found.is_empty() {
        return None;
    }
    let names: BTreeSet<&str> = found.iter().map(|d| d.name.as_str()).collect();
    let items = found
        .iter()
        .map(|d| {
            let place = match d.line {
                Some(l) => format!("{}:{l}", d.path),
                None => d.path.clone(),
            };
            let version = d.version.as_deref().map(|v| format!(" {v}")).unwrap_or_default();
            let wanted = d
                .pq_from
                .as_ref()
                .map(|v| format!(", post-quantum from {v}"))
                .unwrap_or_default();
            format!("{place} {}{version} ({}{wanted})", d.name, d.scope.as_str())
        })
        .collect();
    // Only development and test tools: lower.
    let severity = if found.iter().all(|d| matches!(d.scope, Scope::Dev | Scope::Test)) {
        Severity::Low
    } else {
        Severity::Medium
    };
    Some(make(
        names.iter().copied().collect::<Vec<_>>().join(", "),
        listed(items),
        severity,
    ))
}

/// The findings a scan raises, in a fixed order.
pub fn findings(scan: &CodeScan) -> Vec<Finding> {
    use FindingClass::{EcosystemBlocked, FixNow};
    let mut out = Vec::new();
    out.extend(uses(
        scan,
        |p, level| level == 0 && matches!(p, "pke" | "key-agree"),
        |algs, items| {
            finding(
                "code.kex.quantum-vulnerable",
                Severity::Medium,
                FixNow,
                format!("Code uses encryption a quantum computer could break: {algs}"),
                items,
                "Move key exchange to hybrid ML-KEM (X25519MLKEM768) and encryption to ML-KEM, using a library version that offers them.",
            )
        },
    ));
    out.extend(uses(
        scan,
        |p, level| level == 0 && p == "signature",
        |algs, items| {
            finding(
                "code.signature.quantum-vulnerable",
                Severity::Low,
                EcosystemBlocked,
                format!("Code uses signatures a quantum computer could break: {algs}"),
                items,
                "Plan a move to ML-DSA where both sides are yours. Signatures others must check wait until their software supports ML-DSA.",
            )
        },
    ));
    out.extend(uses(
        scan,
        |p, _| p == "hash",
        |algs, items| {
            finding(
                "code.hash.weak",
                Severity::Low,
                FixNow,
                format!("Code uses broken hashes: {algs}"),
                items,
                "Use SHA-256 or stronger for signatures, passwords and integrity checks. A checksum with no security role can stay: record an exception.",
            )
        },
    ));
    out.extend(uses(
        scan,
        |p, _| matches!(p, "block-cipher" | "stream-cipher"),
        |algs, items| {
            finding(
                "code.cipher.weak",
                Severity::High,
                FixNow,
                format!("Code uses broken encryption: {algs}"),
                items,
                "Use AES-256-GCM or ChaCha20-Poly1305, then re-encrypt data the old cipher protected.",
            )
        },
    ));
    if !scan.keys.is_empty() {
        let items = scan
            .keys
            .iter()
            .map(|k| format!("{}:{} {}", k.path, k.line, k.label))
            .collect();
        let title = match scan.keys.len() {
            1 => "A private key is stored in the code".to_owned(),
            n => format!("{n} private keys are stored in the code"),
        };
        out.push(finding(
            "code.private-key",
            Severity::High,
            FixNow,
            title,
            listed(items),
            "Treat the key as exposed: replace it, remove it from the code and its history, and load keys from a secret store.",
        ));
    }
    out.extend(libraries(scan, PqState::Replace, |names, items, severity| {
        finding(
            "code.library.no-pq",
            severity,
            FixNow,
            format!("Encryption libraries with no post-quantum version: {names}"),
            items,
            "Replace each library with one that offers ML-KEM and ML-DSA, such as the maintained library named in the playbook.",
        )
    }));
    out.extend(libraries(scan, PqState::Upgrade, |names, items, severity| {
        finding(
            "code.library.upgrade",
            severity,
            FixNow,
            format!("Encryption libraries to upgrade for post-quantum support: {names}"),
            items,
            "Upgrade each library to the version listed, which offers post-quantum algorithms.",
        )
    }));
    for (control, title, fix) in [
        (
            "iac.tls.legacy-protocol",
            "Infrastructure or proxy config allows SSL 3, TLS 1.0 or TLS 1.1",
            "Restrict TLS protocols to TLSv1.2 and TLSv1.3, or pick a load balancer policy that does.",
        ),
        (
            "iac.tls.no-pq",
            "Load balancer TLS policies in infrastructure code lack post-quantum key exchange",
            "Update the TLS policy in Terraform or CloudFormation to a post-quantum policy.",
        ),
        (
            "iac.key.weak",
            "Infrastructure configures a weak RSA key under 2048 bits",
            "Update the key specification to RSA_2048 or stronger.",
        ),
        (
            "iac.key.quantum-vulnerable",
            "Infrastructure provisions quantum-vulnerable asymmetric keys",
            "Plan migration of KMS signing keys to ML-DSA or use symmetric envelopes.",
        ),
    ] {
        let matching: Vec<_> = scan
            .iac_findings
            .iter()
            .filter(|i| i.control == control)
            .collect();
        if let Some(sev) = matching.iter().map(|i| i.severity).max() {
            let items: BTreeSet<String> = matching
                .iter()
                .map(|i| format!("{}:{} {} ({})", i.path, i.line, i.current, i.rule))
                .collect();
            out.push(finding(
                control,
                sev,
                FixNow,
                title.to_owned(),
                listed(items),
                fix,
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Ecosystem, KeyInCode, Provenance, Use};

    fn use_of(algorithm: &'static str, primitive: &'static str, level: u8, line: usize) -> Use {
        Use {
            algorithm: algorithm.into(),
            primitive: primitive.into(),
            level,
            path: "src/a.py".into(),
            line,
            language: "python".into(),
            rule: "python-x".into(),
        }
    }

    fn dep(name: &str, state: PqState, scope: Scope) -> Dependency {
        Dependency {
            ecosystem: Ecosystem::Pypi,
            name: name.into(),
            version: Some("1.0".into()),
            scope,
            provenance: Provenance::Resolved,
            state,
            pq_from: (state == PqState::Upgrade).then_some("49.0.0".into()),
            note: "".into(),
            source: "".into(),
            path: "poetry.lock".into(),
            line: Some(3),
            fix: None,
        }
    }

    #[test]
    fn each_problem_is_one_finding_listing_every_place() {
        let scan = CodeScan {
            uses: vec![
                use_of("RSA", "pke", 0, 1),
                use_of("ECDH", "key-agree", 0, 2),
                use_of("ECDSA", "signature", 0, 3),
                use_of("ML-KEM-768", "kem", 3, 4),
                use_of("MD5", "hash", 0, 5),
                use_of("RC4", "stream-cipher", 0, 6),
            ],
            keys: vec![KeyInCode {
                path: "deploy/key.pem".into(),
                line: 1,
                label: "RSA PRIVATE KEY".into(),
            }],
            dependencies: vec![
                dep("rsa", PqState::Replace, Scope::Dev),
                dep("cryptography", PqState::Upgrade, Scope::Prod),
                dep("pycryptodome", PqState::Unknown, Scope::Prod),
            ],
            ..Default::default()
        };
        let f = findings(&scan);
        let controls: Vec<_> = f.iter().map(|f| f.control).collect();
        assert_eq!(
            controls,
            [
                "code.kex.quantum-vulnerable",
                "code.signature.quantum-vulnerable",
                "code.hash.weak",
                "code.cipher.weak",
                "code.private-key",
                "code.library.no-pq",
                "code.library.upgrade"
            ]
        );
        assert_eq!(
            f[0].title,
            "Code uses encryption a quantum computer could break: ECDH, RSA"
        );
        assert_eq!(f[0].items, ["src/a.py:1 RSA", "src/a.py:2 ECDH"]);
        assert_eq!(f[1].class, FindingClass::EcosystemBlocked);
        assert_eq!(f[4].items, ["deploy/key.pem:1 RSA PRIVATE KEY"]);
        // Development tools only: low.
        assert_eq!(f[5].severity, Severity::Low);
        assert_eq!(f[6].severity, Severity::Medium);
        assert_eq!(
            f[6].items,
            ["poetry.lock:3 cryptography 1.0 (prod, post-quantum from 49.0.0)"]
        );
    }

    #[test]
    fn post_quantum_code_raises_nothing_and_long_lists_are_cut() {
        let mut scan = CodeScan::default();
        scan.uses.push(use_of("ML-DSA-65", "signature", 3, 1));
        assert!(findings(&scan).is_empty());
        scan.uses = (1..=150).map(|l| use_of("SHA-1", "hash", 0, l)).collect();
        let f = findings(&scan);
        assert_eq!(f[0].items.len(), ITEMS_MAX + 1);
        assert_eq!(f[0].items.last().map(String::as_str), Some("and 50 more"));
    }
}
