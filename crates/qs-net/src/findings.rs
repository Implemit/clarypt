//! Findings from scan evidence.
//!
//! Wording is fixed here and reviewed like code: no generated prose. Each
//! finding names its control so retests compare like with like, carries the
//! evidence state it rests on, and lists the exact items found.

use std::time::{SystemTime, UNIX_EPOCH};

use qshift_core::ssh::{KEX_PSEUDO, SshAlgorithm, SshKind};
use qshift_core::{CipherSuite, EvidenceState, FindingClass, Kex, QuantumStatus, Severity, TlsVersion};
use qshift_tls::KeyExchangeParams;
use serde::Serialize;

use crate::scan::TlsReport;
use crate::ssh::SshServer;
use crate::ssh_confirm::KexEvidence;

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

fn finding(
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

use EvidenceState::{Completed, Offered, Selected};
use FindingClass::{EcosystemBlocked, FixNow};

/// Findings across the legs of one target. Each control appears once, with the
/// highest severity any leg gave it. When more than one leg was assessed, an item
/// seen on only some legs names them, e.g. `TLS 1.0 (IPv6 only)`.
pub fn legs_findings(legs: &[TlsReport]) -> Vec<Finding> {
    let assessed: Vec<&TlsReport> = legs.iter().filter(|r| r.reachable()).collect();
    let per_leg: Vec<Vec<Finding>> = assessed.iter().map(|r| tls_findings(r)).collect();
    if per_leg.len() < 2 {
        return per_leg.into_iter().next().unwrap_or_default();
    }
    let label = |i: usize| {
        assessed[i]
            .family
            .map_or_else(|| format!("leg {}", i + 1), |f| f.label().to_owned())
    };
    let mut out: Vec<Finding> = Vec::new();
    for leg in &per_leg {
        for f in leg {
            match out.iter_mut().find(|o| o.control == f.control) {
                Some(o) => {
                    o.severity = o.severity.max(f.severity);
                    for item in &f.items {
                        if !o.items.contains(item) {
                            o.items.push(item.clone());
                        }
                    }
                }
                None => out.push(f.clone()),
            }
        }
    }
    for f in &mut out {
        for item in &mut f.items {
            let on: Vec<usize> = (0..per_leg.len())
                .filter(|&i| {
                    per_leg[i]
                        .iter()
                        .any(|g| g.control == f.control && g.items.contains(item))
                })
                .collect();
            if on.len() < per_leg.len() {
                let names: Vec<String> = on.iter().map(|&i| label(i)).collect();
                *item = format!("{item} ({} only)", names.join(", "));
            }
        }
    }
    out
}

pub fn tls_findings(r: &TlsReport) -> Vec<Finding> {
    let mut out = Vec::new();
    if !r.reachable() {
        return out;
    }

    // Post-quantum key exchange.
    let pq = |draft: bool, min: EvidenceState| {
        r.groups.iter().any(|g| {
            qshift_core::NamedGroup::by_code(g.group).is_some_and(|n| n.is_post_quantum() && n.draft == draft)
                && g.state.is_some_and(|s| s >= min)
        })
    };
    if !r.supports(TlsVersion::Tls13) {
        out.push(finding(
            "tls.kex.no-pq",
            Severity::High,
            FixNow,
            Selected,
            "No post-quantum key exchange: TLS 1.3 is off",
            Vec::new(),
            "Turn on TLS 1.3 and enable the X25519MLKEM768 group.",
        ));
    } else if !pq(false, Selected) && !pq(true, Selected) {
        let classical = r
            .groups
            .iter()
            .filter(|g| g.state.is_some())
            .map(|g| g.name.to_owned())
            .collect();
        out.push(finding(
            "tls.kex.no-pq",
            Severity::High,
            FixNow,
            Selected,
            "No post-quantum key exchange",
            classical,
            "Enable the X25519MLKEM768 group. Recent OpenSSL, BoringSSL, rustls and most CDNs support it.",
        ));
    } else if !pq(false, Selected) {
        out.push(finding(
            "tls.kex.draft-only",
            Severity::Medium,
            FixNow,
            Selected,
            "Only a pre-standard Kyber group is offered",
            vec!["X25519Kyber768Draft00".to_owned()],
            "Replace the draft Kyber group with X25519MLKEM768.",
        ));
    } else if !pq(false, Completed) {
        let names = r
            .groups
            .iter()
            .filter(|g| g.state == Some(Selected))
            .map(|g| format!("{}: {}", g.name, g.note.as_deref().unwrap_or("not confirmed")))
            .collect();
        out.push(finding(
            "tls.kex.pq-unconfirmed",
            Severity::Info,
            FixNow,
            Selected,
            "Post-quantum group selected but not confirmed by a full handshake",
            names,
            "No action needed if the group is intended. A full handshake check will run when a second engine supports it.",
        ));
    }

    // Protocol versions.
    if r.supports(TlsVersion::Ssl3) {
        out.push(finding(
            "tls.version.ssl3",
            Severity::Critical,
            FixNow,
            Selected,
            "Server allows SSL 3.0",
            Vec::new(),
            "Turn off SSL 3.0. Allow TLS 1.2 and TLS 1.3 only.",
        ));
    }
    let old: Vec<String> = [(TlsVersion::Tls10, "TLS 1.0"), (TlsVersion::Tls11, "TLS 1.1")]
        .into_iter()
        .filter(|(v, _)| r.supports(*v))
        .map(|(_, n)| n.to_owned())
        .collect();
    if !old.is_empty() {
        out.push(finding(
            "tls.version.deprecated",
            Severity::High,
            FixNow,
            Selected,
            format!("Server allows {}", old.join(" and ")),
            old,
            "Turn off TLS 1.0 and 1.1. Allow TLS 1.2 and TLS 1.3 only.",
        ));
    }

    // Cipher suites, across every version.
    let mut broken = Vec::new();
    let mut critical = false;
    let mut no_fs = Vec::new();
    let mut weak_kx = Vec::new();
    for scan in &r.suites {
        for a in &scan.accepted {
            let Some(s) = CipherSuite::by_code(a.code) else {
                continue;
            };
            if s.classically_broken() {
                critical |= s.export
                    || matches!(s.cipher, qshift_core::Cipher::Null)
                    || matches!(s.auth, qshift_core::Auth::Anon);
                push_unique(&mut broken, s.name);
            } else if matches!(s.kex, Kex::Rsa | Kex::Dh | Kex::Ecdh) {
                push_unique(&mut no_fs, s.name);
            }
            if let Some(k) = &a.key_exchange {
                match k.params {
                    KeyExchangeParams::Dhe { prime_bits, .. } if prime_bits < 2048 => {
                        push_unique(&mut weak_kx, &format!("DHE {prime_bits}-bit"));
                    }
                    KeyExchangeParams::Ecdhe { group: Some(g), .. }
                        if qshift_core::NamedGroup::by_code(g)
                            .is_some_and(|n| n.status == QuantumStatus::ClassicallyBroken) =>
                    {
                        push_unique(&mut weak_kx, &format!("curve {g:#06x}"));
                    }
                    KeyExchangeParams::RsaExport { modulus_bits } => {
                        push_unique(&mut weak_kx, &format!("export RSA {modulus_bits}-bit"));
                    }
                    _ => {}
                }
            }
        }
    }
    if !broken.is_empty() {
        out.push(finding(
            "tls.suite.broken",
            if critical {
                Severity::Critical
            } else {
                Severity::High
            },
            FixNow,
            Selected,
            format!("{} broken cipher suites allowed", broken.len()),
            broken,
            "Remove NULL, anonymous, export, RC4, DES, 3DES and IDEA suites.",
        ));
    }
    if !no_fs.is_empty() {
        out.push(finding(
            "tls.suite.no-forward-secrecy",
            Severity::Medium,
            FixNow,
            Selected,
            format!("{} suites without forward secrecy", no_fs.len()),
            no_fs,
            "Remove TLS_RSA_* and static DH suites. Keep ECDHE suites.",
        ));
    }
    if !weak_kx.is_empty() {
        out.push(finding(
            "tls.kex.weak-params",
            Severity::High,
            FixNow,
            Selected,
            "Weak key-exchange parameters",
            weak_kx,
            "Use DH groups of at least 2048 bits (ffdhe2048 or larger), or drop DHE suites.",
        ));
    }

    // Certificates.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    for c in r.certificates.iter().filter(|c| c.position == 0) {
        let cert = &c.cert;
        let who = cert.subject.clone();
        if cert.key.status == QuantumStatus::ClassicallyBroken {
            out.push(finding(
                "tls.cert.weak-key",
                Severity::High,
                FixNow,
                Selected,
                format!("Certificate uses a weak key: {}", cert.key.algorithm),
                vec![who.clone()],
                "Reissue the certificate with ECDSA P-256 or RSA 2048 or larger.",
            ));
        }
        if cert.signature.status == QuantumStatus::ClassicallyBroken && !cert.self_issued {
            out.push(finding(
                "tls.cert.weak-signature",
                Severity::High,
                FixNow,
                Selected,
                format!("Certificate signed with {}", cert.signature.algorithm),
                vec![who.clone()],
                "Reissue the certificate with a SHA-256 or stronger signature.",
            ));
        }
        if cert.not_after < now {
            out.push(finding(
                "tls.cert.expired",
                Severity::High,
                FixNow,
                Selected,
                "Certificate has expired",
                vec![who.clone()],
                "Renew the certificate.",
            ));
        }
        if cert.key.status == QuantumStatus::QuantumVulnerable {
            out.push(finding(
                "tls.cert.quantum-vulnerable",
                Severity::Low,
                EcosystemBlocked,
                Selected,
                format!(
                    "Certificate key can be broken by a quantum computer: {}",
                    cert.key.algorithm
                ),
                vec![who],
                "Track only. Public CAs do not issue ML-DSA certificates yet.",
            ));
        }
    }
    trust_findings(r, &mut out);
    out
}

/// Chains the trust store rejects. Unsupported algorithms are untested, not untrusted,
/// so they raise nothing here.
fn trust_findings(r: &TlsReport, out: &mut Vec<Finding>) {
    use qshift_tls::TrustOutcome as T;
    // Mail servers on port 25 deliver to each other without checking certificates,
    // unless MTA-STS or DANE says otherwise.
    let opportunistic = r.starttls == Some(qshift_tls::Starttls::Smtp) && r.port == 25;
    let level = if opportunistic {
        Severity::Low
    } else {
        Severity::Medium
    };
    let leaf_subject = |hash: &str| {
        r.certificates
            .iter()
            .find(|c| c.cert.sha256 == hash)
            .map_or_else(|| hash.to_owned(), |c| c.cert.subject.clone())
    };
    let add =
        |out: &mut Vec<Finding>, control: &'static str, title: &str, fix: &'static str, item: String| {
            if let Some(f) = out.iter_mut().find(|f| f.control == control) {
                if !f.items.contains(&item) {
                    f.items.push(item);
                }
            } else {
                out.push(finding(control, level, FixNow, Selected, title, vec![item], fix));
            }
        };
    for chain in &r.chains {
        let Some(leaf) = chain.certificates.first() else {
            continue;
        };
        let item = format!("{} ({})", leaf_subject(leaf), chain.trust.store);
        match chain.trust.outcome {
            T::UnknownIssuer => add(
                out,
                "tls.cert.untrusted",
                "Certificate does not chain to a trusted root",
                "Use a certificate from a public CA, and send the full chain including intermediates.",
                item,
            ),
            T::NameMismatch => add(
                out,
                "tls.cert.name-mismatch",
                "Certificate is not valid for this name",
                "Reissue the certificate with this hostname in its subject alternative names.",
                format!(
                    "{} for {}",
                    leaf_subject(leaf),
                    chain.trust.name.as_deref().unwrap_or("?")
                ),
            ),
            T::Expired | T::NotYetValid => {
                if !out.iter().any(|f| f.control == "tls.cert.expired") {
                    out.push(finding(
                        "tls.cert.expired",
                        Severity::High,
                        FixNow,
                        Selected,
                        "A certificate in the chain is outside its validity period",
                        vec![item],
                        "Renew the certificate, and replace any expired intermediate.",
                    ));
                }
            }
            T::BadSignature | T::WrongPurpose | T::Invalid => add(
                out,
                "tls.cert.invalid",
                "Certificate chain is not valid",
                "Reissue the certificate for TLS server use and send a complete, correctly ordered chain.",
                item,
            ),
            T::Trusted | T::UnsupportedAlgorithm | T::NotChecked => {}
        }
    }
}

/// `confirmed` holds full key exchange results from `confirm_ssh`; pass an
/// empty slice when only the KEXINIT was read.
pub fn ssh_findings(s: &SshServer, confirmed: &[KexEvidence]) -> Vec<Finding> {
    let mut out = Vec::new();
    let k = &s.kexinit;
    let kex: Vec<&String> = k
        .kex
        .iter()
        .filter(|n| !KEX_PSEUDO.contains(&n.as_str()))
        .collect();
    let pq_kex = kex
        .iter()
        .any(|n| SshAlgorithm::status_of(SshKind::Kex, n) == QuantumStatus::Hybrid);
    if !pq_kex {
        out.push(finding(
            "ssh.kex.no-pq",
            Severity::High,
            FixNow,
            Offered,
            "No post-quantum key exchange offered",
            kex.iter().map(|n| (*n).clone()).collect(),
            "Upgrade to OpenSSH 9.9 or later and allow mlkem768x25519-sha256.",
        ));
    } else {
        let pq: Vec<&KexEvidence> = confirmed
            .iter()
            .filter(|e| SshAlgorithm::status_of(SshKind::Kex, &e.name) == QuantumStatus::Hybrid)
            .collect();
        if !pq.is_empty() && !pq.iter().any(|e| e.state == EvidenceState::Completed) {
            out.push(finding(
                "ssh.kex.pq-unconfirmed",
                Severity::Info,
                FixNow,
                Offered,
                "Post-quantum key exchange offered but not confirmed by a full key exchange",
                pq.iter()
                    .map(|e| format!("{}: {}", e.name, e.note.as_deref().unwrap_or("not confirmed")))
                    .collect(),
                "No action needed if the method is intended. A full key exchange check will run when a second engine supports it.",
            ));
        }
    }
    let broken = |kind: SshKind, names: &[String]| -> Vec<String> {
        names
            .iter()
            .filter(|n| SshAlgorithm::status_of(kind, n) == QuantumStatus::ClassicallyBroken)
            .cloned()
            .collect()
    };
    let checks = [
        (
            "ssh.kex.broken",
            SshKind::Kex,
            &k.kex,
            "SHA-1 or 1024-bit key exchange offered",
            "Remove diffie-hellman-group1-sha1, group14-sha1 and group-exchange-sha1.",
        ),
        (
            "ssh.hostkey.broken",
            SshKind::HostKey,
            &k.host_key,
            "SHA-1 or DSA host key signatures offered",
            "Remove ssh-rsa and ssh-dss. Keep rsa-sha2-256, rsa-sha2-512 and ssh-ed25519.",
        ),
        (
            "ssh.cipher.broken",
            SshKind::Cipher,
            &k.ciphers_s2c,
            "Broken ciphers offered",
            "Remove 3des-cbc, blowfish-cbc, cast128-cbc, arcfour and none.",
        ),
        (
            "ssh.mac.broken",
            SshKind::Mac,
            &k.macs_s2c,
            "MD5 MACs offered",
            "Remove hmac-md5 MACs.",
        ),
    ];
    for (control, kind, names, title, fix) in checks {
        let items = broken(kind, names);
        if !items.is_empty() {
            // A broken key exchange that completed is stronger evidence than one advertised.
            let completed = kind == SshKind::Kex
                && confirmed
                    .iter()
                    .any(|e| e.state == EvidenceState::Completed && items.contains(&e.name));
            let evidence = if completed {
                EvidenceState::Completed
            } else {
                Offered
            };
            out.push(finding(
                control,
                Severity::Medium,
                FixNow,
                evidence,
                title,
                items,
                fix,
            ));
        }
    }
    if !k.strict_kex() {
        out.push(finding(
            "ssh.kex.no-strict",
            Severity::Low,
            FixNow,
            Offered,
            "Strict key exchange not offered (Terrapin)",
            Vec::new(),
            "Upgrade to OpenSSH 9.6 or later.",
        ));
    }
    if s.ident.protocol == "1.99" {
        out.push(finding(
            "ssh.protocol.v1",
            Severity::High,
            FixNow,
            Offered,
            "Server also accepts SSH protocol 1",
            vec![s.ident.software.clone()],
            "Turn off SSH protocol 1.",
        ));
    }
    let host_keys: Vec<String> = k
        .host_key
        .iter()
        .filter(|n| SshAlgorithm::status_of(SshKind::HostKey, n) == QuantumStatus::QuantumVulnerable)
        .cloned()
        .collect();
    if !host_keys.is_empty() {
        out.push(finding(
            "ssh.hostkey.quantum-vulnerable",
            Severity::Low,
            EcosystemBlocked,
            Offered,
            "Host keys can be broken by a quantum computer",
            host_keys,
            "Track only. SSH has no standard post-quantum host key yet.",
        ));
    }
    out
}

fn push_unique(v: &mut Vec<String>, item: &str) {
    if !v.iter().any(|x| x == item) {
        v.push(item.to_owned());
    }
}

/// Highest severity first, then by control.
pub fn sort(findings: &mut [Finding]) {
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.control.cmp(b.control)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::{Identification, KexInit};

    fn ssh(kex: &[&str], host_key: &[&str]) -> SshServer {
        let v = |x: &[&str]| x.iter().map(|s| (*s).to_owned()).collect();
        SshServer {
            addr: ([192, 0, 2, 1], 22).into(),
            ident: Identification {
                protocol: "2.0".into(),
                software: "OpenSSH_9.0".into(),
                comments: None,
                pre_banner_lines: 0,
            },
            kexinit: KexInit {
                kex: v(kex),
                host_key: v(host_key),
                ciphers_c2s: v(&["aes256-ctr"]),
                ciphers_s2c: v(&["aes256-ctr"]),
                macs_c2s: v(&["hmac-sha2-256"]),
                macs_s2c: v(&["hmac-sha2-256"]),
                compression_c2s: v(&["none"]),
                compression_s2c: v(&["none"]),
                first_kex_follows: false,
            },
        }
    }

    #[test]
    fn ssh_without_pq_is_high() {
        let f = ssh_findings(
            &ssh(
                &["curve25519-sha256", "diffie-hellman-group14-sha1"],
                &["ssh-rsa", "ssh-ed25519"],
            ),
            &[],
        );
        let controls: Vec<&str> = f.iter().map(|f| f.control).collect();
        assert!(controls.contains(&"ssh.kex.no-pq"));
        assert!(controls.contains(&"ssh.kex.broken"));
        assert!(controls.contains(&"ssh.hostkey.broken"));
        assert!(controls.contains(&"ssh.kex.no-strict"));
        assert!(
            f.iter()
                .any(|f| f.control == "ssh.hostkey.quantum-vulnerable" && f.class == EcosystemBlocked)
        );
    }

    #[test]
    fn ssh_with_mlkem_has_no_pq_finding() {
        let f = ssh_findings(
            &ssh(
                &[
                    "mlkem768x25519-sha256",
                    "curve25519-sha256",
                    "kex-strict-s-v00@openssh.com",
                ],
                &["ssh-ed25519"],
            ),
            &[],
        );
        assert!(
            !f.iter()
                .any(|f| f.control == "ssh.kex.no-pq" || f.control == "ssh.kex.no-strict")
        );
    }

    #[test]
    fn ssh_confirmation_changes_evidence() {
        let s = ssh(
            &[
                "mlkem768x25519-sha256",
                "diffie-hellman-group14-sha1",
                "kex-strict-s-v00@openssh.com",
            ],
            &["ssh-ed25519"],
        );
        let ev = |name: &str, state, note: Option<&str>| KexEvidence {
            name: name.into(),
            state,
            note: note.map(str::to_owned),
        };
        let done = [
            ev("mlkem768x25519-sha256", EvidenceState::Completed, None),
            ev("diffie-hellman-group14-sha1", EvidenceState::Completed, None),
        ];
        let f = ssh_findings(&s, &done);
        assert!(!f.iter().any(|f| f.control == "ssh.kex.pq-unconfirmed"));
        assert!(
            f.iter()
                .any(|f| f.control == "ssh.kex.broken" && f.evidence == EvidenceState::Completed)
        );

        let failed = [ev(
            "mlkem768x25519-sha256",
            EvidenceState::Offered,
            Some("key exchange failed: timeout"),
        )];
        let f = ssh_findings(&s, &failed);
        assert!(f.iter().any(|f| f.control == "ssh.kex.pq-unconfirmed"));
        assert!(
            f.iter()
                .any(|f| f.control == "ssh.kex.broken" && f.evidence == EvidenceState::Offered)
        );
    }

    #[test]
    fn unreachable_tls_has_no_findings() {
        let r = TlsReport {
            host: "example.com".into(),
            port: 443,
            starttls: None,
            server_name: None,
            addr: None,
            versions: Vec::new(),
            suites: Vec::new(),
            groups: Vec::new(),
            certificates: Vec::new(),
            family: None,
            no_route: false,
            chains: Vec::new(),
            errors: vec!["versions: timed out".into()],
        };
        assert!(tls_findings(&r).is_empty());
    }

    #[test]
    fn legs_merge_and_name_where_an_item_was_seen() {
        use crate::scan::IpFamily;
        use qshift_tls::{VersionResult, VersionSupport};
        let leg = |family, versions: &[TlsVersion]| TlsReport {
            host: "www.example.com".into(),
            port: 443,
            starttls: None,
            server_name: Some("www.example.com".into()),
            addr: None,
            family: Some(family),
            no_route: false,
            versions: versions
                .iter()
                .map(|&version| VersionResult {
                    version,
                    support: VersionSupport::Supported,
                    addr: None,
                })
                .collect(),
            suites: Vec::new(),
            groups: Vec::new(),
            certificates: Vec::new(),
            chains: Vec::new(),
            errors: Vec::new(),
        };
        let v4 = leg(IpFamily::Ipv4, &[TlsVersion::Tls13, TlsVersion::Tls11]);
        let v6 = leg(
            IpFamily::Ipv6,
            &[TlsVersion::Tls13, TlsVersion::Tls11, TlsVersion::Tls10],
        );
        let f = legs_findings(&[v4.clone(), v6]);
        let old = f
            .iter()
            .find(|f| f.control == "tls.version.deprecated")
            .unwrap_or_else(|| panic!("no deprecated-version finding: {f:?}"));
        assert!(old.items.contains(&"TLS 1.1".to_owned()), "{:?}", old.items);
        assert!(
            old.items.contains(&"TLS 1.0 (IPv6 only)".to_owned()),
            "{:?}",
            old.items
        );
        assert_eq!(f.iter().filter(|x| x.control == "tls.kex.no-pq").count(), 1);

        // One reachable leg reads exactly like a single scan.
        let mut down = leg(IpFamily::Ipv6, &[]);
        down.errors.push("connection refused".into());
        assert_eq!(legs_findings(&[v4.clone(), down]), tls_findings(&v4));
        assert!(legs_findings(&[]).is_empty());
    }

    #[test]
    fn trust_outcomes_become_findings() {
        use crate::scan::ChainEvidence;
        use qshift_tls::enumerate::{VersionResult, VersionSupport};
        use qshift_tls::{TrustOutcome, TrustResult};
        let chain = |leaf: &str, outcome| ChainEvidence {
            certificates: vec![leaf.to_owned(), "ca".to_owned()],
            trust: TrustResult {
                store: "test store",
                outcome,
                name: Some("mail.example.com".into()),
                detail: None,
            },
        };
        let report = |chains: Vec<ChainEvidence>, starttls, port| TlsReport {
            host: "mail.example.com".into(),
            port,
            starttls,
            server_name: Some("mail.example.com".into()),
            addr: None,
            family: None,
            no_route: false,
            versions: vec![VersionResult {
                version: TlsVersion::Tls13,
                support: VersionSupport::Supported,
                addr: None,
            }],
            suites: Vec::new(),
            groups: Vec::new(),
            certificates: Vec::new(),
            chains,
            errors: Vec::new(),
        };
        let controls = |r: &TlsReport| {
            tls_findings(r)
                .into_iter()
                .filter(|f| f.control.starts_with("tls.cert."))
                .map(|f| (f.control, f.severity, f.items.len()))
                .collect::<Vec<_>>()
        };

        let r = report(
            vec![
                chain("rsa", TrustOutcome::UnknownIssuer),
                chain("ecdsa", TrustOutcome::UnknownIssuer),
                chain("other", TrustOutcome::NameMismatch),
            ],
            None,
            443,
        );
        assert_eq!(
            controls(&r),
            vec![
                ("tls.cert.untrusted", Severity::Medium, 2),
                ("tls.cert.name-mismatch", Severity::Medium, 1)
            ]
        );
        let smtp = report(
            vec![chain("a", TrustOutcome::UnknownIssuer)],
            Some(qshift_tls::Starttls::Smtp),
            25,
        );
        assert_eq!(controls(&smtp), vec![("tls.cert.untrusted", Severity::Low, 1)]);
        for quiet in [
            TrustOutcome::Trusted,
            TrustOutcome::UnsupportedAlgorithm,
            TrustOutcome::NotChecked,
        ] {
            assert!(
                controls(&report(vec![chain("a", quiet)], None, 443)).is_empty(),
                "{quiet:?}"
            );
        }
        let expired = report(vec![chain("a", TrustOutcome::Expired)], None, 443);
        assert_eq!(controls(&expired), vec![("tls.cert.expired", Severity::High, 1)]);
    }
}
