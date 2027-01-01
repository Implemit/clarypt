use std::time::{SystemTime, UNIX_EPOCH};

use clarypt_core::{CipherSuite, EvidenceState, FindingClass, Kex, QuantumStatus, Severity, TlsVersion};
use clarypt_tls::KeyExchangeParams;

use crate::scan::TlsReport;

use super::{Finding, finding, push_unique};

use EvidenceState::{Completed, Selected};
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
    let (mut breakable, mut breakable_certs) = (Vec::new(), Vec::new());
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
                "Reissue the certificate with ECDSA P-384 or RSA 2048 or larger.",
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
        } else {
            // Short-lived certificates renew in their last third, so a 47-day ACME
            // certificate is not "expiring" for most of its life.
            let remaining = cert.not_after - now;
            let lifetime = (cert.not_after - cert.not_before).max(0);
            if remaining <= (14 * 86_400).min(lifetime / 6) {
                out.push(finding(
                    "tls.cert.expiring-soon",
                    Severity::High,
                    FixNow,
                    Selected,
                    "Certificate expires within 14 days",
                    vec![who.clone()],
                    "Renew the certificate now and turn on automatic renewal.",
                ));
            } else if remaining <= (30 * 86_400).min(lifetime / 3) {
                out.push(finding(
                    "tls.cert.expiring-soon",
                    Severity::Medium,
                    FixNow,
                    Selected,
                    "Certificate expires within 30 days",
                    vec![who.clone()],
                    "Renew the certificate and turn on automatic renewal.",
                ));
            }
            // The 200-day and 47-day limits bind publicly trusted certificates only.
            let public = r.chains.iter().any(|ch| {
                ch.certificates.first() == Some(&cert.sha256)
                    && ch.trust.outcome == clarypt_tls::TrustOutcome::Trusted
            });
            if public && !cert.self_issued {
                let lifetime_days = lifetime / 86_400;
                if lifetime_days > 200 {
                    out.push(finding(
                        "tls.cert.long-lifetime",
                        Severity::Info,
                        FixNow,
                        Selected,
                        "Certificate lifetime exceeds 200 days",
                        vec![who.clone()],
                        "Use automated renewal such as ACME to prepare for 200-day and 47-day certificate limits.",
                    ));
                }
            }
        }
        if cert.key.status == QuantumStatus::QuantumVulnerable {
            push_unique(&mut breakable, &cert.key.algorithm);
            push_unique(&mut breakable_certs, &format!("{who}: {}", cert.key.algorithm));
        }
    }
    // A server can hold an RSA and an elliptic-curve certificate. Both go in the one
    // finding, because frameworks can give their algorithms different dates.
    if !breakable.is_empty() {
        out.push(finding(
            "tls.cert.quantum-vulnerable",
            Severity::Low,
            EcosystemBlocked,
            Selected,
            format!(
                "Certificate key can be broken by a quantum computer: {}",
                breakable.join(", ")
            ),
            breakable_certs,
            "Track only. Public CAs do not issue ML-DSA certificates yet.",
        ));
    }
    trust_findings(r, &mut out);
    client_auth_findings(r, &mut out);
    out
}

/// Client certificate requests, one finding per control across TLS versions.
fn client_auth_findings(r: &TlsReport, out: &mut Vec<Finding>) {
    for f in r.client_auth.iter().flat_map(crate::mtls::mtls_findings) {
        match out.iter_mut().find(|o| o.control == f.control) {
            Some(o) => {
                for item in &f.items {
                    push_unique(&mut o.items, item);
                }
            }
            None => out.push(f),
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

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
            client_auth: Vec::new(),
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
            client_auth: Vec::new(),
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
            client_auth: Vec::new(),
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

    #[test]
    fn cert_expiry_and_lifetime_findings() {
        use crate::scan::CertEvidence;
        use clarypt_tls::enumerate::{VersionResult, VersionSupport};
        use clarypt_tls::{CertSummary, KeyInfo, SignatureInfo};

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let make_cert = |not_before: i64, not_after: i64| CertSummary {
            sha256: "deadbeef".into(),
            subject: "CN=app.example.com".into(),
            issuer: "CN=Example CA".into(),
            serial: "01".into(),
            dns_names: vec!["app.example.com".into()],
            ip_addresses: Vec::new(),
            not_before,
            not_after,
            self_issued: false,
            ca: false,
            key: KeyInfo {
                algorithm: "ML-DSA-65".into(),
                oid: "2.16.840.1.101.3.4.3.18".into(),
                bits: None,
                status: QuantumStatus::QuantumResistant,
            },
            signature: SignatureInfo {
                algorithm: "ML-DSA-65".into(),
                oid: "2.16.840.1.101.3.4.3.18".into(),
                status: QuantumStatus::QuantumResistant,
            },
            sct_count: 2,
        };
        let trusted = |cert: &CertSummary| crate::scan::ChainEvidence {
            certificates: vec![cert.sha256.clone(), "ca".to_owned()],
            trust: clarypt_tls::TrustResult {
                store: "test store",
                outcome: clarypt_tls::TrustOutcome::Trusted,
                name: Some("app.example.com".into()),
                detail: None,
            },
            der: Vec::new(),
        };
        let report_with = |cert: CertSummary| TlsReport {
            host: "app.example.com".into(),
            port: 443,
            starttls: None,
            server_name: None,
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
            chains: vec![trusted(&cert)],
            certificates: vec![CertEvidence { position: 0, cert }],
            client_auth: Vec::new(),
            errors: Vec::new(),
        };
        let cert_controls = |r: &TlsReport| {
            tls_findings(r)
                .into_iter()
                .filter(|f| f.control.starts_with("tls.cert."))
                .map(|f| (f.control, f.severity))
                .collect::<Vec<_>>()
        };

        // Two certificates are one finding, which names both algorithms.
        let mut both = report_with(make_cert(now - 10 * 86_400, now + 80 * 86_400));
        both.certificates[0].cert.key.algorithm = "ECDSA P-256".into();
        both.certificates[0].cert.key.status = QuantumStatus::QuantumVulnerable;
        let mut rsa = both.certificates[0].clone();
        rsa.cert.key.algorithm = "RSA-2048".into();
        both.certificates.push(rsa);
        let found: Vec<_> = tls_findings(&both)
            .into_iter()
            .filter(|f| f.control == "tls.cert.quantum-vulnerable")
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].title.ends_with(": ECDSA P-256, RSA-2048"), "{found:?}");
        assert_eq!(found[0].items.len(), 2, "{found:?}");
        assert!(found[0].items[1].ends_with(": RSA-2048"), "{found:?}");

        assert_eq!(
            cert_controls(&report_with(make_cert(now - 80 * 86_400, now + 10 * 86_400))),
            vec![("tls.cert.expiring-soon", Severity::High)]
        );
        assert_eq!(
            cert_controls(&report_with(make_cert(now - 65 * 86_400, now + 25 * 86_400))),
            vec![("tls.cert.expiring-soon", Severity::Medium)]
        );
        assert_eq!(
            cert_controls(&report_with(make_cert(now - 10 * 86_400, now + 350 * 86_400))),
            vec![("tls.cert.long-lifetime", Severity::Info)]
        );
        assert!(cert_controls(&report_with(make_cert(now - 5 * 86_400, now + 42 * 86_400))).is_empty());
        // A fresh 30-day certificate is not about to lapse.
        assert!(cert_controls(&report_with(make_cert(now - 86_400, now + 29 * 86_400))).is_empty());
        // A long-lived certificate from a private CA is not held to the public limits.
        let mut private = report_with(make_cert(now - 10 * 86_400, now + 350 * 86_400));
        private.chains.clear();
        assert!(cert_controls(&private).is_empty());
    }
}
