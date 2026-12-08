//! Findings from scan evidence.
//!
//! Wording is fixed here and reviewed like code: no generated prose. Each
//! finding names its control so retests compare like with like, carries the
//! evidence state it rests on, and lists the exact items found.

use std::time::{SystemTime, UNIX_EPOCH};

use clarypt_core::ssh::{KEX_PSEUDO, SshAlgorithm, SshKind};
use clarypt_core::{CipherSuite, EvidenceState, FindingClass, Kex, QuantumStatus, Severity, TlsVersion};
use clarypt_tls::KeyExchangeParams;
use serde::Serialize;

use crate::dnssec::{
    DnssecPosture, ZoneState, active_keys, digest_retired, quantum_key, retired_algorithm, small_rsa,
};
use crate::http::{HSTS_MIN_MAX_AGE, HstsCheck, HstsResult, age_text};
use crate::ike::{IkeReport, Kind, broken_group, weak_group};
use crate::mail::{DaneState, MailPosture, PolicyState, StsMode};
use crate::oidc::{JwkView, OidcPosture};
use crate::saml::{SamlKey, SamlMetadata, xmldsig_retired};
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
            clarypt_core::NamedGroup::by_code(g.group)
                .is_some_and(|n| n.is_post_quantum() && n.draft == draft)
                && g.state.is_some_and(|s| s >= min)
        })
    };
    if !r.supports(TlsVersion::Tls13) {
        out.push(finding(
            "tls.kex.no-pq",
            Severity::High,
            FixNow,
            Selected,
            "Traffic could be read later by a quantum computer: TLS 1.3 is off",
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
            "Traffic could be read later by a quantum computer",
            classical,
            "Enable the X25519MLKEM768 group. Recent OpenSSL, BoringSSL, rustls and most CDNs support it.",
        ));
    } else if !pq(false, Selected) {
        out.push(finding(
            "tls.kex.draft-only",
            Severity::Medium,
            FixNow,
            Selected,
            "Only an early test version of post-quantum encryption is offered",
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
            "Post-quantum encryption picked but not confirmed",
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
            "Server allows SSL 3.0, which is broken",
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
                    || matches!(s.cipher, clarypt_core::Cipher::Null)
                    || matches!(s.auth, clarypt_core::Auth::Anon);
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
                        if clarypt_core::NamedGroup::by_code(g)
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
            "Server allows encryption that can be broken today",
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
            "Past traffic can be read if the server key leaks",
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
            "Server sets up connections with weak keys",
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
                format!(
                    "Certificate uses a broken signature: {}",
                    cert.signature.algorithm
                ),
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
    use clarypt_tls::TrustOutcome as T;
    // Mail servers on port 25 deliver to each other without checking certificates,
    // unless MTA-STS or DANE says otherwise.
    let opportunistic = r.starttls == Some(clarypt_tls::Starttls::Smtp) && r.port == 25;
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
                "Certificate is not trusted by browsers",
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
                        "A certificate in the chain has expired or is not valid yet",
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
            "SSH sessions could be read later by a quantum computer",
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
                "Post-quantum SSH offered but not confirmed",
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
            "SSH sets up sessions with broken methods",
            "Remove diffie-hellman-group1-sha1, group14-sha1 and group-exchange-sha1.",
        ),
        (
            "ssh.hostkey.broken",
            SshKind::HostKey,
            &k.host_key,
            "SSH server proves its identity with broken signatures",
            "Remove ssh-rsa and ssh-dss. Keep rsa-sha2-256, rsa-sha2-512 and ssh-ed25519.",
        ),
        (
            "ssh.cipher.broken",
            SshKind::Cipher,
            &k.ciphers_s2c,
            "SSH allows encryption that can be broken today",
            "Remove 3des-cbc, blowfish-cbc, cast128-cbc, arcfour and none.",
        ),
        (
            "ssh.mac.broken",
            SshKind::Mac,
            &k.macs_s2c,
            "SSH checks messages with broken MD5",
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
            "SSH is open to the Terrapin attack",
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
            "Server accepts SSH version 1, which is broken",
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
            "SSH host keys can be broken by a quantum computer",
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

/// Findings for a domain's public inbound mail posture.
pub fn mail_findings(p: &MailPosture) -> Vec<Finding> {
    let mut out = Vec::new();
    if p.null_mx || p.mx.is_empty() {
        return out;
    }
    let sts = &p.mta_sts;
    let enforce =
        sts.state == PolicyState::Valid && sts.policy.as_ref().is_some_and(|x| x.mode == StsMode::Enforce);

    if sts.state == PolicyState::Invalid {
        out.push(finding(
            "mail.mta-sts.invalid",
            Severity::Medium,
            FixNow,
            Offered,
            "Email security policy (MTA-STS) is broken, so senders ignore it",
            sts.problems.clone(),
            "Fix the policy at https://mta-sts.<domain>/.well-known/mta-sts.txt and keep exactly one _mta-sts TXT record.",
        ));
    }
    let uncovered: Vec<String> =
        p.mx.iter()
            .filter(|h| h.sts_covered == Some(false))
            .map(|h| h.host.clone())
            .collect();
    if !uncovered.is_empty() {
        out.push(finding(
            "mail.mta-sts.mx-not-covered",
            if enforce { Severity::High } else { Severity::Medium },
            FixNow,
            Offered,
            if enforce {
                "Mail servers missing from the MTA-STS policy will not get mail"
            } else {
                "MX hosts missing from the MTA-STS policy"
            },
            uncovered,
            "Add an mx line for each MX host to the MTA-STS policy, then change the id in the _mta-sts TXT record.",
        ));
    }

    let dane_unknown =
        p.mx.iter()
            .any(|h| matches!(h.dane, DaneState::NotChecked | DaneState::LookupFailed(_)));
    let dane_everywhere = p.mx.iter().all(|h| h.dane == DaneState::Published);
    if !enforce && !dane_everywhere && !dane_unknown {
        let mut items = vec![match (&sts.state, sts.policy.as_ref().map(|x| x.mode)) {
            (PolicyState::Valid, Some(StsMode::Testing)) => "MTA-STS: testing mode".to_owned(),
            (PolicyState::Valid, Some(StsMode::None)) => "MTA-STS: mode none".to_owned(),
            (PolicyState::Invalid, _) => "MTA-STS: invalid".to_owned(),
            _ => "MTA-STS: none".to_owned(),
        }];
        for h in p.mx.iter().filter(|h| h.dane != DaneState::Published) {
            items.push(format!("DANE: none on {}", h.host));
        }
        out.push(finding(
            "mail.tls.not-enforced",
            Severity::Medium,
            FixNow,
            Offered,
            "Email to this domain can be sent without encryption",
            items,
            "Publish an MTA-STS policy in enforce mode, or sign the zone with DNSSEC and publish DANE TLSA records for every MX host.",
        ));
    }

    let not_validated: Vec<String> =
        p.mx.iter()
            .filter_map(|h| match &h.dane {
                DaneState::NotValidated(why) => Some(format!("{}: {why}", h.host)),
                _ => None,
            })
            .collect();
    if !not_validated.is_empty() {
        out.push(finding(
            "mail.dane.not-validated",
            Severity::Medium,
            FixNow,
            Offered,
            "DANE records are not protected by DNSSEC, so senders ignore them",
            not_validated,
            "Sign the zones of the domain and its MX hosts with DNSSEC and publish DS records at the parent, or remove the TLSA records.",
        ));
    }
    let failed: Vec<String> =
        p.mx.iter()
            .filter_map(|h| match &h.dane {
                DaneState::LookupFailed(e) => Some(format!("{}: {e}", h.host)),
                _ => None,
            })
            .collect();
    if !failed.is_empty() {
        out.push(finding(
            "mail.dane.lookup-failed",
            Severity::Medium,
            FixNow,
            Offered,
            "DANE records cannot be looked up, so some senders hold mail",
            failed,
            "Check the DNSSEC signatures of the MX host's zone, for example with dnsviz.net.",
        ));
    }
    let unusable: Vec<String> =
        p.mx.iter()
            .filter(|h| h.dane == DaneState::Unusable)
            .map(|h| h.host.clone())
            .collect();
    if !unusable.is_empty() {
        out.push(finding(
            "mail.dane.unusable",
            Severity::Low,
            FixNow,
            Offered,
            "DANE records are of a type mail senders ignore",
            unusable,
            "Publish DANE-EE (3 1 1) or DANE-TA (2 1 1) records instead.",
        ));
    }
    let mismatched: Vec<String> =
        p.mx.iter()
            .flat_map(|h| {
                h.dane_checks
                    .iter()
                    .filter(|c| !c.matched() && **c != clarypt_tls::DaneMatch::NotChecked)
                    .map(move |c| {
                        let why = match c {
                            clarypt_tls::DaneMatch::TrustAnchorChainFails(d) => {
                                format!("chain does not verify to the DANE-TA certificate: {d}")
                            }
                            _ => "no TLSA record matches the certificate".to_owned(),
                        };
                        format!("{}: {why}", h.host)
                    })
            })
            .collect();
    if !mismatched.is_empty() {
        out.push(finding(
            "mail.dane.mismatch",
            Severity::High,
            FixNow,
            Completed,
            "Mail certificate does not match its DANE records, so some senders will not deliver",
            mismatched,
            "Publish TLSA records for the current certificate key before changing certificates, and keep the old record until the change is done.",
        ));
    }
    if matches!(p.tls_rpt.state, PolicyState::Absent | PolicyState::Invalid) {
        out.push(finding(
            "mail.tls-rpt.missing",
            Severity::Info,
            FixNow,
            Offered,
            "No address set for email encryption reports (TLS-RPT)",
            if p.tls_rpt.problems.is_empty() {
                vec![format!("No TXT record at _smtp._tls.{}", p.domain)]
            } else {
                p.tls_rpt.problems.clone()
            },
            "Publish a TXT record at _smtp._tls.<domain>, for example \"v=TLSRPTv1; rua=mailto:tls-reports@<domain>\".",
        ));
    }
    out
}

/// Findings for one host's HSTS header. Nothing when it was not checked.
/// Findings for an IKEv2 gateway. Nothing past IKE_SA_INIT is sent, so the
/// evidence is what the gateway selected from each offer.
pub fn ike_findings(r: &IkeReport) -> Vec<Finding> {
    let mut out = Vec::new();
    if !r.answered {
        return out;
    }
    let groups: Vec<_> = r.accepted(Kind::KeyExchange).collect();
    let weak: Vec<String> = groups
        .iter()
        .filter(|g| weak_group(g.id))
        .map(|g| g.name.to_owned())
        .collect();
    if !weak.is_empty() {
        let broken = groups.iter().any(|g| broken_group(g.id));
        out.push(finding(
            "ike.kex.weak-group",
            if broken { Severity::High } else { Severity::Medium },
            FixNow,
            Selected,
            "VPN sets up connections with weak keys",
            weak,
            "Remove MODP groups under 2048 bits and groups 22, 23 and 24. Use Curve25519, ECP-256, ECP-384 or MODP-3072 and above.",
        ));
    }
    let ciphers: Vec<_> = r
        .accepted(Kind::Encryption)
        .filter(|e| matches!(e.id, 2 | 3))
        .collect();
    if !ciphers.is_empty() {
        out.push(finding(
            "ike.encr.weak",
            if ciphers.iter().any(|e| e.id == 2) {
                Severity::High
            } else {
                Severity::Medium
            },
            FixNow,
            Selected,
            "VPN accepts broken encryption (DES or 3DES)",
            ciphers.iter().map(|e| e.name.to_owned()).collect(),
            "Remove DES and 3DES. Use AES-GCM, or AES-CBC with a SHA-2 integrity algorithm.",
        ));
    }
    let hashes: Vec<String> = r
        .accepted(Kind::Prf)
        .chain(r.accepted(Kind::Integrity))
        .filter(|h| matches!(h.id, 1 | 2))
        .map(|h| match h.kind {
            Kind::Prf => format!("PRF {}", h.name),
            _ => format!("integrity {}", h.name),
        })
        .collect();
    if !hashes.is_empty() {
        let md5 = hashes.iter().any(|h| h.contains("MD5"));
        out.push(finding(
            "ike.hash.weak",
            if md5 { Severity::Medium } else { Severity::Low },
            FixNow,
            Selected,
            "VPN accepts broken hashes (MD5 or SHA-1)",
            hashes,
            "Remove MD5 and SHA-1. Use SHA2-256 or stronger, or an AEAD cipher such as AES-GCM.",
        ));
    }
    let pq_accepted = r.accepted(Kind::AdditionalKeyExchange).next().is_some();
    if !pq_accepted {
        out.push(finding(
            "ike.kex.no-pq",
            Severity::High,
            FixNow,
            Selected,
            "VPN traffic could be read later by a quantum computer",
            groups.iter().map(|g| g.name.to_owned()).collect(),
            "Add ML-KEM-768 as an additional key exchange (RFC 9370). strongSwan 6 supports it.",
        ));
    } else if !r.chosen.is_empty()
        && !r
            .chosen
            .iter()
            .any(|a| a.kind == Kind::AdditionalKeyExchange && a.id != 0)
    {
        out.push(finding(
            "ike.kex.pq-not-preferred",
            Severity::Medium,
            FixNow,
            Selected,
            "VPN supports post-quantum encryption but does not use it first",
            r.chosen.iter().map(|a| a.name.to_owned()).collect(),
            "Put the proposals with ML-KEM first in the gateway's configuration.",
        ));
    }
    out
}

pub fn hsts_findings(h: &HstsCheck) -> Vec<Finding> {
    const SET: &str = "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response, once every subdomain serves HTTPS.";
    let item = |extra: &str| vec![format!("{} {extra}", h.url).trim_end().to_owned()];
    match &h.result {
        HstsResult::NotChecked { .. } => Vec::new(),
        HstsResult::Missing => vec![finding(
            "http.hsts.missing",
            Severity::Low,
            FixNow,
            Completed,
            "Browsers are not told to always use HTTPS (HSTS)",
            item(""),
            SET,
        )],
        HstsResult::Off => vec![finding(
            "http.hsts.missing",
            Severity::Low,
            FixNow,
            Completed,
            "Browsers are told they may stop using HTTPS (HSTS max-age=0)",
            item(""),
            SET,
        )],
        HstsResult::Invalid { reason } => vec![finding(
            "http.hsts.invalid",
            Severity::Low,
            FixNow,
            Completed,
            "Browsers ignore the always-use-HTTPS setting (HSTS)",
            item(&format!("({reason})")),
            "Send one Strict-Transport-Security header with a numeric max-age and each directive once.",
        )],
        HstsResult::Set { policy } if policy.max_age < HSTS_MIN_MAX_AGE => vec![finding(
            "http.hsts.short-max-age",
            Severity::Low,
            FixNow,
            Completed,
            "The always-use-HTTPS setting (HSTS) lasts under a year",
            item(&format!(
                "(max-age={}, {})",
                policy.max_age,
                age_text(policy.max_age)
            )),
            "Raise max-age to at least 31536000 (one year).",
        )],
        HstsResult::Set { .. } => Vec::new(),
    }
}

/// Findings for the zone holding a domain. Algorithm and key findings rest on
/// the published records, so they stand even when validation was not checked.
pub fn dnssec_findings(p: &DnssecPosture) -> Vec<Finding> {
    let mut out = Vec::new();
    let zone = p.zone.clone().unwrap_or_else(|| p.domain.clone());
    let key = |k: &crate::dnssec::KeyView| {
        let bits = k.bits.map(|b| format!(", {b} bits")).unwrap_or_default();
        format!(
            "{zone} {} {}: {} ({}){bits}",
            k.role, k.key_tag, k.algorithm_name, k.algorithm
        )
    };
    match &p.state {
        ZoneState::Bogus { reason } => out.push(finding(
            "dns.dnssec.bogus",
            Severity::High,
            FixNow,
            Completed,
            "DNS signatures (DNSSEC) fail, so some users cannot reach this domain",
            vec![format!("{zone}: {reason}")],
            "Make the DS record at the registrar match a published KSK, or re-sign the zone. Validating resolvers answer SERVFAIL for every name in it until then.",
        )),
        ZoneState::NoDs => out.push(finding(
            "dns.dnssec.no-ds",
            Severity::Medium,
            FixNow,
            Completed,
            "DNS is signed, but signing is not turned on at the registrar",
            vec![zone.clone()],
            "Publish a SHA-256 DS record for the KSK at the registrar.",
        )),
        ZoneState::Unsigned => out.push(finding(
            "dns.dnssec.unsigned",
            Severity::Info,
            FixNow,
            Completed,
            "DNS answers are not signed (DNSSEC), so they can be faked",
            vec![zone.clone()],
            "Sign the zone with algorithm 13 (ECDSAP256SHA256) and publish its DS record at the registrar.",
        )),
        ZoneState::Validated | ZoneState::NotChecked { .. } => {}
    }
    let retired: Vec<String> = active_keys(p).filter(|k| retired_algorithm(k)).map(key).collect();
    if !retired.is_empty() {
        out.push(finding(
            "dns.dnssec.weak-algorithm",
            Severity::Medium,
            FixNow,
            Offered,
            "DNS signing uses an old method that is being retired",
            retired,
            "Roll the zone to algorithm 13 (ECDSAP256SHA256) or 15 (ED25519). Validators are dropping SHA-1, and then treat the zone as unsigned.",
        ));
    }
    let small: Vec<String> = active_keys(p).filter(|k| small_rsa(k)).map(key).collect();
    if !small.is_empty() {
        out.push(finding(
            "dns.dnssec.small-key",
            Severity::Medium,
            FixNow,
            Offered,
            "DNS signing keys are too small",
            small,
            "Use RSA keys of at least 2048 bits, or roll to algorithm 13 (ECDSAP256SHA256).",
        ));
    }
    let weak_ds: Vec<String> =
        p.ds.iter()
            .filter(|d| digest_retired(d.digest_type))
            .map(|d| format!("{zone} DS {}: {}", d.key_tag, d.digest_name))
            .collect();
    if !weak_ds.is_empty() {
        out.push(finding(
            "dns.dnssec.weak-digest",
            Severity::Low,
            FixNow,
            Offered,
            "The registrar's DNS signing record (DS) uses an old hash",
            weak_ds,
            "Publish a SHA-256 DS record at the registrar and remove the SHA-1 or GOST one.",
        ));
    }
    let mut quantum: Vec<String> = Vec::new();
    for k in active_keys(p).filter(|k| quantum_key(k)) {
        let item = format!("{} ({})", k.algorithm_name, k.algorithm);
        if !quantum.contains(&item) {
            quantum.push(item);
        }
    }
    if !quantum.is_empty() {
        out.push(finding(
            "dns.dnssec.quantum-vulnerable",
            Severity::Low,
            EcosystemBlocked,
            Offered,
            "DNS signatures can be broken by a quantum computer",
            quantum,
            "Track only. No post-quantum DNSSEC algorithm is standardised yet.",
        ));
    }
    out
}

/// Findings for an OpenID provider's discovery document and published keys.
/// Keys are evidence of publication only: which one signs tokens is unknown.
pub fn oidc_findings(p: &OidcPosture, now: i64) -> Vec<Finding> {
    let mut out = Vec::new();
    let leaked: Vec<String> = p
        .keys
        .iter()
        .filter(|k| !k.private_members.is_empty())
        .map(|k| format!("{} (has {})", k.label(), k.private_members.join(", ")))
        .collect();
    if !leaked.is_empty() {
        out.push(finding(
            "oidc.jwks.private-key",
            Severity::Critical,
            FixNow,
            Offered,
            "Secret sign-in keys are published for anyone to read",
            leaked,
            "Remove these keys from the JWKS now and replace them. Anyone who fetched them can sign tokens. Publish public members only.",
        ));
    }
    let small: Vec<String> = p
        .keys
        .iter()
        .filter(|k| k.kty == "RSA" && k.bits.is_some_and(|b| b < 2048))
        .map(JwkView::label)
        .collect();
    if !small.is_empty() {
        out.push(finding(
            "oidc.jwks.weak-key",
            Severity::High,
            FixNow,
            Offered,
            "Sign-in token keys are too small",
            small,
            "Replace them with RSA-2048 or larger, or with P-256 keys, and roll clients over.",
        ));
    }
    if let Some(d) = &p.discovery
        && d.id_token_signing_alg_values_supported
            .iter()
            .any(|a| a == "none")
    {
        out.push(finding(
            "oidc.alg.none",
            Severity::Medium,
            FixNow,
            Offered,
            "Sign-in provider allows unsigned tokens",
            vec![p.discovery_url.clone().unwrap_or_default()],
            "Remove none from id_token_signing_alg_values_supported.",
        ));
    }
    if let Some((asked, said)) = p.issuer_mismatch() {
        out.push(finding(
            "oidc.issuer-mismatch",
            Severity::Medium,
            FixNow,
            Offered,
            "Sign-in settings name a different provider",
            vec![format!("asked for {asked}, the document says {said}")],
            "Serve each issuer's discovery document at its own URL with that exact issuer value. Clients reject a mismatch.",
        ));
    }
    if let Some(uri) = p.jwks_uri.as_deref().filter(|u| u.starts_with("http://")) {
        out.push(finding(
            "oidc.jwks.plain-http",
            Severity::High,
            FixNow,
            Offered,
            "Sign-in keys are served without encryption",
            vec![uri.to_owned()],
            "Serve the JWKS over HTTPS and update jwks_uri. Over HTTP an attacker can swap in their own keys.",
        ));
    }
    let expired: Vec<String> = p
        .keys
        .iter()
        .filter_map(|k| {
            let c = k.cert.as_ref()?;
            (c.not_after < now).then(|| {
                format!(
                    "{} (certificate expired {})",
                    k.label(),
                    crate::cbom::rfc3339(c.not_after)
                )
            })
        })
        .collect();
    if !expired.is_empty() {
        out.push(finding(
            "oidc.jwks.cert-expired",
            Severity::Low,
            FixNow,
            Offered,
            "Sign-in keys have expired certificates",
            expired,
            "Remove retired keys from the JWKS, or reissue their certificates.",
        ));
    }
    let quantum: Vec<String> = p
        .keys
        .iter()
        .filter(|k| k.status == QuantumStatus::QuantumVulnerable)
        .map(JwkView::label)
        .collect();
    if !quantum.is_empty() {
        out.push(finding(
            "oidc.jwks.quantum-vulnerable",
            Severity::Low,
            EcosystemBlocked,
            Offered,
            "Sign-in token keys can be broken by a quantum computer",
            quantum,
            "Track only. Plan ML-DSA keys once the provider and its clients support them.",
        ));
    }
    out
}

/// Findings for one SAML metadata document. Keys are evidence of publication
/// only: which one signs assertions is unknown.
pub fn saml_findings(m: &SamlMetadata, now: i64) -> Vec<Finding> {
    let mut out = Vec::new();
    let broken: Vec<String> = m
        .keys
        .iter()
        .filter(|k| k.status == QuantumStatus::ClassicallyBroken)
        .map(SamlKey::label)
        .collect();
    if !broken.is_empty() {
        out.push(finding(
            "saml.cert.weak-key",
            Severity::High,
            FixNow,
            Offered,
            "Single sign-on (SAML) keys can be broken today",
            broken,
            "Replace them with RSA-2048 or larger, or P-256 keys. Publish the new certificate next to the old one before switching.",
        ));
    }
    let weak: Vec<String> = m
        .signature_methods
        .iter()
        .chain(&m.digest_methods)
        .filter(|a| xmldsig_retired(a))
        .cloned()
        .collect();
    if !weak.is_empty() {
        out.push(finding(
            "saml.metadata.weak-signature",
            Severity::Medium,
            FixNow,
            Offered,
            "Single sign-on settings are signed with SHA-1, which is broken",
            weak,
            "Sign the metadata with rsa-sha256 and a SHA-256 digest.",
        ));
    }
    if let Some(t) = m.valid_until.filter(|t| *t < now) {
        out.push(finding(
            "saml.metadata.expired",
            Severity::Medium,
            FixNow,
            Offered,
            "Single sign-on settings have expired",
            vec![format!("validUntil {}", crate::cbom::rfc3339(t))],
            "Publish metadata with a validUntil date in the future and refresh it before that date. Consumers that honour validUntil refuse it.",
        ));
    }
    let expired: Vec<String> = m
        .keys
        .iter()
        .filter(|k| k.not_after < now)
        .map(|k| format!("{} (expired {})", k.label(), crate::cbom::rfc3339(k.not_after)))
        .collect();
    if !expired.is_empty() {
        out.push(finding(
            "saml.cert.expired",
            Severity::Low,
            FixNow,
            Offered,
            "Single sign-on certificates have expired",
            expired,
            "Publish a new certificate next to the old one, switch signing to it, then remove the old one.",
        ));
    }
    if !m.unreadable.is_empty() {
        out.push(finding(
            "saml.cert.unreadable",
            Severity::Low,
            FixNow,
            Offered,
            "Single sign-on certificates cannot be read",
            m.unreadable.clone(),
            "Publish each certificate as base64 DER in ds:X509Certificate.",
        ));
    }
    let quantum: Vec<String> = m
        .keys
        .iter()
        .filter(|k| k.status == QuantumStatus::QuantumVulnerable)
        .map(SamlKey::label)
        .collect();
    if !quantum.is_empty() {
        out.push(finding(
            "saml.keys.quantum-vulnerable",
            Severity::Low,
            EcosystemBlocked,
            Offered,
            "Single sign-on keys can be broken by a quantum computer",
            quantum,
            "Track only. XML signatures have no standard post-quantum algorithm yet.",
        ));
    }
    out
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
        use clarypt_tls::{VersionResult, VersionSupport};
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
        use clarypt_tls::enumerate::{VersionResult, VersionSupport};
        use clarypt_tls::{TrustOutcome, TrustResult};
        let chain = |leaf: &str, outcome| ChainEvidence {
            certificates: vec![leaf.to_owned(), "ca".to_owned()],
            trust: TrustResult {
                store: "test store",
                outcome,
                name: Some("mail.example.com".into()),
                detail: None,
            },
            der: Vec::new(),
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
            Some(clarypt_tls::Starttls::Smtp),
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

    mod dnssec {
        use super::super::dnssec_findings;
        use crate::dnssec::*;

        fn key(role: &'static str, tag: u16, algorithm: u8, bits: Option<u32>) -> KeyView {
            KeyView {
                role,
                key_tag: tag,
                algorithm,
                algorithm_name: algorithm_name(algorithm),
                bits,
                revoked: false,
            }
        }

        fn posture(state: ZoneState, keys: Vec<KeyView>, ds: &[(u8, u8)]) -> DnssecPosture {
            DnssecPosture {
                domain: "example.com".into(),
                zone: Some("example.com".into()),
                state,
                keys,
                ds: ds
                    .iter()
                    .map(|(a, d)| DsView {
                        key_tag: 1,
                        algorithm: *a,
                        algorithm_name: algorithm_name(*a),
                        digest_type: *d,
                        digest_name: digest_name(*d),
                    })
                    .collect(),
                errors: Vec::new(),
            }
        }

        fn controls(p: &DnssecPosture) -> Vec<&'static str> {
            dnssec_findings(p).iter().map(|f| f.control).collect()
        }

        #[test]
        fn modern_signed_zone_is_track_only() {
            let p = posture(
                ZoneState::Validated,
                vec![key("KSK", 1, 13, None), key("ZSK", 2, 13, None)],
                &[(13, 2)],
            );
            assert_eq!(controls(&p), ["dns.dnssec.quantum-vulnerable"]);
            assert_eq!(dnssec_findings(&p)[0].items, ["ECDSAP256SHA256 (13)"]);
        }

        #[test]
        fn legacy_zone_lists_each_problem() {
            let p = posture(
                ZoneState::Validated,
                vec![key("KSK", 1, 5, Some(2048)), key("ZSK", 2, 8, Some(1024))],
                &[(5, 1), (5, 2)],
            );
            assert_eq!(
                controls(&p),
                [
                    "dns.dnssec.weak-algorithm",
                    "dns.dnssec.small-key",
                    "dns.dnssec.weak-digest",
                    "dns.dnssec.quantum-vulnerable"
                ]
            );
            let f = dnssec_findings(&p);
            assert_eq!(f[0].items, ["example.com KSK 1: RSASHA1 (5), 2048 bits"]);
            assert_eq!(f[1].items, ["example.com ZSK 2: RSASHA256 (8), 1024 bits"]);
        }

        #[test]
        fn revoked_keys_do_not_count() {
            let mut old = key("KSK", 9, 5, Some(1024));
            old.revoked = true;
            let p = posture(
                ZoneState::Validated,
                vec![old, key("KSK", 1, 13, None)],
                &[(13, 2)],
            );
            assert_eq!(controls(&p), ["dns.dnssec.quantum-vulnerable"]);
        }

        #[test]
        fn states_map_to_controls() {
            assert_eq!(
                controls(&posture(ZoneState::Unsigned, vec![], &[])),
                ["dns.dnssec.unsigned"]
            );
            assert_eq!(
                controls(&posture(ZoneState::NoDs, vec![key("KSK", 1, 15, None)], &[]))[0],
                "dns.dnssec.no-ds"
            );
            let bogus = posture(
                ZoneState::Bogus { reason: "x".into() },
                vec![key("KSK", 1, 13, None)],
                &[(13, 2)],
            );
            assert_eq!(controls(&bogus)[0], "dns.dnssec.bogus");
            let unknown = posture(ZoneState::NotChecked { reason: "x".into() }, vec![], &[]);
            assert!(controls(&unknown).is_empty());
            assert!(!unknown.assessed());
        }
    }

    mod oidc {
        use super::super::oidc_findings;
        use crate::oidc::*;

        fn posture(jwks: &str, algs: &[&str]) -> OidcPosture {
            OidcPosture {
                issuer: Some("https://id.example.com".into()),
                discovery_url: Some(discovery_url("https://id.example.com")),
                discovery: Some(Discovery {
                    issuer: Some("https://id.example.com".into()),
                    jwks_uri: Some("https://id.example.com/keys".into()),
                    id_token_signing_alg_values_supported: algs.iter().map(|a| (*a).to_owned()).collect(),
                }),
                jwks_uri: Some("https://id.example.com/keys".into()),
                jwks_read: true,
                keys: parse_jwks(jwks.as_bytes()).unwrap_or_else(|e| panic!("{e}")),
                errors: Vec::new(),
            }
        }

        fn controls(p: &OidcPosture) -> Vec<&'static str> {
            oidc_findings(p, 0).iter().map(|f| f.control).collect()
        }

        #[test]
        fn ordinary_provider_is_track_only() {
            let p = posture(
                r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"a","use":"sig"}]}"#,
                &["ES256"],
            );
            assert_eq!(controls(&p), ["oidc.jwks.quantum-vulnerable"]);
            assert_eq!(oidc_findings(&p, 0)[0].items, ["kid a: EC P-256 (signing)"]);
        }

        #[test]
        fn each_problem_has_its_control() {
            // A 1024-bit modulus: 128 bytes of 0xff.
            let n = "_".repeat(170) + "w";
            let p = posture(
                &format!(r#"{{"keys":[{{"kty":"RSA","kid":"old","n":"{n}","e":"AQAB","d":"x"}}]}}"#),
                &["RS256", "none"],
            );
            assert_eq!(
                controls(&p),
                [
                    "oidc.jwks.private-key",
                    "oidc.jwks.weak-key",
                    "oidc.alg.none",
                    "oidc.jwks.quantum-vulnerable"
                ]
            );
        }

        #[test]
        fn ml_dsa_keys_are_not_quantum_findings() {
            let p = posture(
                r#"{"keys":[{"kty":"AKP","alg":"ML-DSA-65","pub":"a"}]}"#,
                &["ML-DSA-65"],
            );
            assert!(controls(&p).is_empty());
        }
    }

    mod saml {
        use super::super::saml_findings;
        use crate::saml::*;
        use clarypt_core::QuantumStatus;

        fn key(status: QuantumStatus, algorithm: &str, not_after: i64) -> SamlKey {
            SamlKey {
                entity_id: "https://idp.example.test".into(),
                role: "IDPSSODescriptor".into(),
                purpose: "signing".into(),
                subject: "CN=idp".into(),
                algorithm: algorithm.into(),
                bits: None,
                status,
                not_after,
                sha256: String::new(),
                active_use: "unknown",
            }
        }

        fn controls(m: &SamlMetadata, now: i64) -> Vec<&'static str> {
            saml_findings(m, now).iter().map(|f| f.control).collect()
        }

        #[test]
        fn current_metadata_is_track_only() {
            let m = SamlMetadata {
                keys: vec![key(QuantumStatus::QuantumVulnerable, "RSA-2048", 2_000_000_000)],
                signature_methods: vec!["http://www.w3.org/2001/04/xmldsig-more#rsa-sha256".into()],
                valid_until: Some(2_000_000_000),
                ..SamlMetadata::default()
            };
            assert_eq!(controls(&m, 1_800_000_000), ["saml.keys.quantum-vulnerable"]);
        }

        #[test]
        fn each_problem_has_its_control() {
            let m = SamlMetadata {
                keys: vec![key(QuantumStatus::ClassicallyBroken, "RSA-1024", 1)],
                signature_methods: vec!["http://www.w3.org/2000/09/xmldsig#rsa-sha1".into()],
                digest_methods: vec!["http://www.w3.org/2000/09/xmldsig#sha1".into()],
                valid_until: Some(5),
                unreadable: vec!["x: the certificate is not base64".into()],
                ..SamlMetadata::default()
            };
            assert_eq!(
                controls(&m, 10),
                [
                    "saml.cert.weak-key",
                    "saml.metadata.weak-signature",
                    "saml.metadata.expired",
                    "saml.cert.expired",
                    "saml.cert.unreadable"
                ]
            );
        }
    }

    mod hsts {
        use super::super::hsts_findings;
        use crate::http::*;

        fn check(result: HstsResult) -> HstsCheck {
            HstsCheck {
                host: "example.com".into(),
                url: "https://example.com/".into(),
                status: Some(200),
                header: None,
                result,
            }
        }

        fn controls(result: HstsResult) -> Vec<&'static str> {
            hsts_findings(&check(result)).iter().map(|f| f.control).collect()
        }

        fn set(max_age: u64) -> HstsResult {
            HstsResult::Set {
                policy: HstsPolicy {
                    max_age,
                    include_subdomains: true,
                    preload: false,
                },
            }
        }

        #[test]
        fn each_state_maps_to_its_control() {
            assert_eq!(controls(HstsResult::Missing), ["http.hsts.missing"]);
            assert_eq!(controls(HstsResult::Off), ["http.hsts.missing"]);
            assert_eq!(
                controls(HstsResult::Invalid {
                    reason: "max-age is missing".into()
                }),
                ["http.hsts.invalid"]
            );
            assert_eq!(controls(set(86_400)), ["http.hsts.short-max-age"]);
            assert!(controls(set(HSTS_MIN_MAX_AGE)).is_empty());
        }

        #[test]
        fn not_checked_is_never_a_finding_or_a_pass() {
            let c = check(HstsResult::NotChecked {
                reason: "timed out".into(),
            });
            assert!(hsts_findings(&c).is_empty());
            assert!(!matches!(c.result, HstsResult::Set { .. }));
        }

        #[test]
        fn short_max_age_names_the_value() {
            let f = hsts_findings(&check(set(300)));
            assert_eq!(f[0].items, ["https://example.com/ (max-age=300, 300 seconds)"]);
        }
    }

    mod mail {
        use super::super::mail_findings;
        use crate::mail::*;
        use clarypt_core::Severity;

        fn host(name: &str, dane: DaneState, covered: Option<bool>) -> MailHost {
            MailHost {
                host: name.into(),
                preference: 10,
                implicit: false,
                address_dnssec: DnssecState::Secure,
                sts_covered: covered,
                dane,
                tlsa: Vec::new(),
                tlsa_records: Vec::new(),
                dane_checks: Vec::new(),
            }
        }

        fn posture(mode: Option<StsMode>, hosts: Vec<MailHost>, rpt: PolicyState) -> MailPosture {
            MailPosture {
                domain: "example.com".into(),
                scope: SCOPE,
                dnssec_validated: true,
                null_mx: false,
                mx_dnssec: DnssecState::Secure,
                mx: hosts,
                mta_sts: MtaSts {
                    state: if mode.is_some() {
                        PolicyState::Valid
                    } else {
                        PolicyState::Absent
                    },
                    id: mode.map(|_| "1".into()),
                    policy: mode.map(|mode| StsPolicy {
                        mode,
                        mx: vec!["mx1.example.com".into()],
                        max_age: 86_400,
                    }),
                    problems: Vec::new(),
                },
                tls_rpt: TlsRpt {
                    state: rpt,
                    rua: Vec::new(),
                    problems: Vec::new(),
                },
                errors: Vec::new(),
            }
        }

        fn controls(p: &MailPosture) -> Vec<(&'static str, Severity)> {
            mail_findings(p).iter().map(|f| (f.control, f.severity)).collect()
        }

        #[test]
        fn enforce_with_reports_is_clean() {
            let p = posture(
                Some(StsMode::Enforce),
                vec![host("mx1.example.com", DaneState::None, Some(true))],
                PolicyState::Valid,
            );
            assert!(controls(&p).is_empty());
        }

        #[test]
        fn nothing_published() {
            let p = posture(
                None,
                vec![host("mx1.example.com", DaneState::None, None)],
                PolicyState::Absent,
            );
            assert_eq!(
                controls(&p),
                vec![
                    ("mail.tls.not-enforced", Severity::Medium),
                    ("mail.tls-rpt.missing", Severity::Info)
                ]
            );
        }

        #[test]
        fn dane_on_every_host_is_enforcement() {
            let p = posture(
                Some(StsMode::Testing),
                vec![host("mx1.example.com", DaneState::Published, Some(true))],
                PolicyState::Valid,
            );
            assert!(controls(&p).is_empty());
        }

        #[test]
        fn uncovered_mx_under_enforce_is_high() {
            let p = posture(
                Some(StsMode::Enforce),
                vec![
                    host("mx1.example.com", DaneState::None, Some(true)),
                    host("mx2.example.com", DaneState::None, Some(false)),
                ],
                PolicyState::Valid,
            );
            let f = mail_findings(&p);
            assert_eq!(
                controls(&p),
                vec![("mail.mta-sts.mx-not-covered", Severity::High)]
            );
            assert_eq!(f[0].items, vec!["mx2.example.com".to_owned()]);
        }

        #[test]
        fn unknown_dane_is_not_reported_as_missing() {
            let p = posture(
                None,
                vec![host("mx1.example.com", DaneState::NotChecked, None)],
                PolicyState::Valid,
            );
            assert!(controls(&p).is_empty());
        }

        #[test]
        fn dane_problems() {
            let mut bad = host("mx1.example.com", DaneState::Published, None);
            bad.dane_checks = vec![clarypt_tls::DaneMatch::EndEntity, clarypt_tls::DaneMatch::NoMatch];
            let p = posture(
                None,
                vec![
                    bad,
                    host("mx2.example.com", DaneState::NotValidated("x".into()), None),
                    host("mx3.example.com", DaneState::Unusable, None),
                ],
                PolicyState::Valid,
            );
            assert_eq!(
                controls(&p),
                vec![
                    ("mail.tls.not-enforced", Severity::Medium),
                    ("mail.dane.not-validated", Severity::Medium),
                    ("mail.dane.unusable", Severity::Low),
                    ("mail.dane.mismatch", Severity::High),
                ]
            );
        }

        #[test]
        fn null_mx_has_no_findings() {
            let mut p = posture(None, Vec::new(), PolicyState::Absent);
            p.null_mx = true;
            assert!(controls(&p).is_empty());
        }
    }
}
