use clarypt_core::{EvidenceState, FindingClass, Severity, TlsVersion};
use clarypt_net::{Finding, HstsCheck, HstsResult, KexEvidence, SshServer, TlsReport};
use clarypt_tls::{Starttls, TrustOutcome, VersionSupport};

pub(crate) fn print_code(scan: &clarypt_code::CodeScan) {
    use std::collections::BTreeMap;
    const SHOWN: usize = 5;
    let mut by_alg: BTreeMap<(bool, &str), Vec<&clarypt_code::Use>> = BTreeMap::new();
    for u in &scan.uses {
        by_alg.entry((u.level > 0, &u.algorithm)).or_default().push(u);
    }
    if by_alg.is_empty() {
        println!("No calls to algorithms to replace or post-quantum algorithms found.");
    }
    for ((ready, name), uses) in &by_alg {
        let state = if *ready { "post-quantum" } else { "replace" };
        let places = if uses.len() == 1 { "place" } else { "places" };
        println!("{name}  {state}  {} {places}", uses.len());
        for u in uses.iter().take(SHOWN) {
            println!("  {}:{}", u.path, u.line);
        }
        if uses.len() > SHOWN {
            println!("  and {} more", uses.len() - SHOWN);
        }
    }
    if !scan.keys.is_empty() {
        println!("Private keys in the code  {}", scan.keys.len());
        for k in &scan.keys {
            println!("  {}:{}  {}", k.path, k.line, k.label);
        }
    }
    if !scan.dependencies.is_empty() {
        println!("Cryptography libraries  {}", scan.dependencies.len());
        for d in &scan.dependencies {
            let version = d.version.as_deref().unwrap_or("version not pinned");
            let state = match (d.state, d.pq_from.as_deref()) {
                (clarypt_code::PqState::Ready, _) => "post-quantum".to_owned(),
                (clarypt_code::PqState::Upgrade, Some(from)) => format!("post-quantum from {from}"),
                (clarypt_code::PqState::Unknown, Some(from)) => {
                    format!("post-quantum from {from}, version unknown")
                }
                (clarypt_code::PqState::Replace, _) => "replace, no post-quantum version".to_owned(),
                _ => "unknown".to_owned(),
            };
            let line = d.line.map(|l| format!(":{l}")).unwrap_or_default();
            let scope = match d.scope {
                clarypt_code::Scope::Unknown => String::new(),
                s => format!(" ({})", s.as_str()),
            };
            println!("  {} {version}{scope}  {state}  {}{line}", d.name, d.path);
        }
    }
    let c = &scan.coverage;
    let langs: Vec<String> = c.languages.iter().map(|(l, n)| format!("{l} {n}")).collect();
    println!(
        "Read {} of {} files{}{}",
        c.files_read,
        c.files_seen,
        if langs.is_empty() {
            String::new()
        } else {
            format!(" ({})", langs.join(", "))
        },
        if c.limit_reached {
            ". Stopped at the file limit."
        } else {
            "."
        }
    );
    if c.manifests_read > 0 {
        println!("Read {} lock files and manifests.", c.manifests_read);
    }
    if c.too_large > 0 {
        println!("Skipped {} files over the size limit.", c.too_large);
    }
    for m in &c.missing_roots {
        println!("Not found: {m}");
    }
}

pub(crate) fn print_dnssec(p: &clarypt_net::dnssec::DnssecPosture) {
    use clarypt_net::dnssec::ZoneState;
    let zone = p.zone.as_deref().unwrap_or("not found");
    println!("{}  zone {zone}", p.domain);
    let state = match &p.state {
        ZoneState::Validated => "signed, validates".to_owned(),
        ZoneState::NoDs => "signed, no DS record at the parent".to_owned(),
        ZoneState::Unsigned => "not signed".to_owned(),
        ZoneState::Bogus { reason } => format!("fails validation: {reason}"),
        ZoneState::NotChecked { reason } => format!("not checked: {reason}"),
    };
    println!("  {:<14}{state}", "DNSSEC");
    for k in &p.keys {
        let bits = k.bits.map(|b| format!(", {b} bits")).unwrap_or_default();
        let revoked = if k.revoked { ", revoked" } else { "" };
        println!(
            "  {:<14}{} {}: {} ({}){bits}{revoked}",
            "Key", k.role, k.key_tag, k.algorithm_name, k.algorithm
        );
    }
    for d in &p.ds {
        println!(
            "  {:<14}{}: {} ({}), {}",
            "DS", d.key_tag, d.algorithm_name, d.algorithm, d.digest_name
        );
    }
    for e in &p.errors {
        println!("  {:<14}{e}", "Error");
    }
    println!();
}

pub(crate) fn print_oidc(p: &clarypt_net::oidc::OidcPosture) {
    if let Some(issuer) = &p.issuer {
        println!("{issuer}");
    }
    if let Some(d) = &p.discovery {
        if let Some(i) = &d.issuer {
            println!("  {:<14}{i}", "Issuer");
        }
        if !d.id_token_signing_alg_values_supported.is_empty() {
            println!(
                "  {:<14}{}",
                "ID token algs",
                d.id_token_signing_alg_values_supported.join(", ")
            );
        }
    }
    if let Some(uri) = &p.jwks_uri {
        println!("  {:<14}{uri}", "JWKS");
    }
    if p.jwks_read {
        // Publication is all that shows from outside.
        println!("  {:<14}{} published, active use unknown", "Keys", p.keys.len());
        for k in &p.keys {
            let alg = k.alg.as_deref().map(|a| format!(", alg {a}")).unwrap_or_default();
            println!("  {:<14}{}{alg}", "", k.label());
        }
    }
    for e in &p.errors {
        println!("  {:<14}{e}", "Error");
    }
    println!();
}

pub(crate) fn print_ike(r: &clarypt_net::IkeReport) {
    use clarypt_net::ike::{Kind, Outcome};
    let addr = r.address.map(|a| format!(" ({})", a.ip())).unwrap_or_default();
    println!("{}:{}{addr}", r.host, r.port);
    if r.answered {
        let list = |names: Vec<&str>| {
            if names.is_empty() {
                "none".to_owned()
            } else {
                names.join(", ")
            }
        };
        println!(
            "  {:<14}{}",
            "Chosen",
            list(r.chosen.iter().map(|a| a.name).collect())
        );
        for (label, kind) in [
            ("Encryption", Kind::Encryption),
            ("PRF", Kind::Prf),
            ("Integrity", Kind::Integrity),
            ("Groups", Kind::KeyExchange),
            ("ML-KEM", Kind::AdditionalKeyExchange),
        ] {
            println!(
                "  {label:<14}{}",
                list(r.accepted(kind).map(|a| a.name).collect())
            );
        }
        if !r.signature_hashes.is_empty() {
            println!("  {:<14}{}", "Signatures", r.signature_hashes.join(", "));
        }
        let silent: Vec<&str> = r
            .results
            .iter()
            .filter(|x| x.outcome == Outcome::NoAnswer)
            .map(|x| x.algorithm.name)
            .collect();
        if !silent.is_empty() {
            println!("  {:<14}{}", "No answer", silent.join(", "));
        }
    } else if r.errors.is_empty() {
        println!("  {:<14}no IKEv2 answer on UDP {}", "IKE", r.port);
    }
    for e in &r.errors {
        println!("  {:<14}{e}", "Error");
    }
    println!();
}

pub(crate) fn print_saml(p: &clarypt_net::saml::SamlPosture) {
    println!("{}", p.url);
    if let Some(m) = &p.metadata {
        let n = m.entities.len();
        let names = if n <= 3 {
            m.entities.join(", ")
        } else {
            format!("{} and {} more", m.entities[..3].join(", "), n - 3)
        };
        println!("  {:<14}{names}", if n == 1 { "Entity" } else { "Entities" });
        if let Some(t) = m.valid_until {
            println!("  {:<14}{}", "Valid until", clarypt_net::cbom::rfc3339(t));
        }
        let signed = if m.signature_methods.is_empty() {
            "not signed".to_owned()
        } else {
            m.signature_methods.join(", ")
        };
        println!("  {:<14}{signed}", "Signature");
        println!("  {:<14}{} published, active use unknown", "Keys", m.keys.len());
        for k in &m.keys {
            println!(
                "  {:<14}{}, {}, expires {}",
                "",
                k.label(),
                k.subject,
                &clarypt_net::cbom::rfc3339(k.not_after)[..10]
            );
        }
        for u in &m.unreadable {
            println!("  {:<14}{u}", "Unreadable");
        }
    }
    for e in &p.errors {
        println!("  {:<14}{e}", "Error");
    }
    println!();
}

/// Seconds as whole days, hours or seconds.
fn duration(secs: u64) -> String {
    let (n, unit) = if secs >= 86_400 && secs.is_multiple_of(86_400) {
        (secs / 86_400, "day")
    } else if secs >= 3_600 && secs.is_multiple_of(3_600) {
        (secs / 3_600, "hour")
    } else {
        (secs, "second")
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

pub(crate) fn print_mail(p: &clarypt_net::mail::MailPosture) {
    use clarypt_net::mail::{DaneState, DnssecState, PolicyState, StsMode};
    println!("{}: {}", p.domain, p.scope.to_ascii_lowercase());
    if p.null_mx {
        println!("The domain accepts no mail (null MX).");
        return;
    }
    let dnssec = match p.mx_dnssec {
        _ if !p.dnssec_validated => "Not checked: this resolver does not return DNSSEC data",
        DnssecState::Secure => "MX records validate",
        DnssecState::Insecure => "Not signed",
        DnssecState::Bogus => "Signatures fail to verify",
        DnssecState::NotChecked => "Not checked",
    };
    println!("  {:<10}{dnssec}", "DNSSEC");
    let sts = &p.mta_sts;
    let sts_line = match (sts.state, &sts.policy) {
        (PolicyState::Valid, Some(policy)) => {
            let mode = match policy.mode {
                StsMode::Enforce => "Enforce",
                StsMode::Testing => "Testing",
                StsMode::None => "None",
            };
            format!(
                "{mode}, cached for {}, mx {}",
                duration(policy.max_age),
                policy.mx.join(", ")
            )
        }
        (PolicyState::Invalid, _) => "Published but unusable".to_owned(),
        (PolicyState::NotChecked, _) => "Not checked".to_owned(),
        _ => "None".to_owned(),
    };
    println!("  {:<10}{sts_line}", "MTA-STS");
    for problem in &sts.problems {
        println!("  {:<10}{problem}", "");
    }
    let rpt = match p.tls_rpt.state {
        PolicyState::Valid => p.tls_rpt.rua.join(", "),
        PolicyState::Invalid => "Published but unusable".to_owned(),
        PolicyState::NotChecked => "Not checked".to_owned(),
        PolicyState::Absent => "None".to_owned(),
    };
    println!("  {:<10}{rpt}", "TLS-RPT");
    for problem in &p.tls_rpt.problems {
        println!("  {:<10}{problem}", "");
    }
    if !p.mx.is_empty() {
        let width = p.mx.iter().map(|h| h.host.len()).max().unwrap_or(4).max(7);
        println!();
        println!("  {:<width$}  {:>4}  {:<9}  DANE", "MX host", "Pref", "MTA-STS");
        for h in &p.mx {
            let covered = match h.sts_covered {
                Some(true) => "Listed",
                Some(false) => "Not listed",
                None => "-",
            };
            let mut kinds: Vec<String> = h
                .tlsa
                .iter()
                .map(|r| format!("{} {} {}", r.usage, r.selector, r.matching))
                .collect();
            kinds.sort();
            kinds.dedup();
            let records = match h.tlsa.len() {
                0 => String::new(),
                1 => format!(" ({})", kinds.join(", ")),
                n => format!(" ({n} records: {})", kinds.join(", ")),
            };
            let dane = match &h.dane {
                DaneState::None => "None".to_owned(),
                DaneState::Published if h.dane_checks.is_empty() => format!("Published{records}"),
                DaneState::Published
                    if h.dane_checks
                        .iter()
                        .all(|c| *c == clarypt_tls::DaneMatch::NotChecked) =>
                {
                    format!("Published{records}, no certificate captured to match")
                }
                DaneState::Published if h.dane_checks.iter().all(clarypt_tls::DaneMatch::matched) => {
                    format!("Matches the certificate{records}")
                }
                DaneState::Published => format!("Does not match the certificate{records}"),
                DaneState::NotValidated(why) => format!("Ignored by senders: {why}"),
                DaneState::Unusable => format!("PKIX usages only{records}"),
                DaneState::LookupFailed(e) => format!("Lookup failed: {e}"),
                DaneState::NotChecked => "Not checked".to_owned(),
            };
            let pref = if h.implicit {
                "A".to_owned()
            } else {
                h.preference.to_string()
            };
            println!("  {:<width$}  {pref:>4}  {covered:<9}  {dane}", h.host);
        }
    }
    for e in &p.errors {
        println!("{e}");
    }
    println!();
}

fn scan_command(c: &clarypt_net::discover::Candidate) -> String {
    let proto = match c.starttls {
        Some(Starttls::Smtp) => " --starttls smtp",
        Some(Starttls::Imap) => " --starttls imap",
        Some(Starttls::Pop3) => " --starttls pop3",
        Some(Starttls::Ldap) => " --starttls ldap",
        Some(Starttls::Ftp) => " --starttls ftp",
        Some(Starttls::Postgres) => " --starttls postgres",
        Some(Starttls::Mysql) => " --starttls mysql",
        Some(Starttls::Rdp) => " --starttls rdp",
        None => "",
    };
    format!("clarypt scan {}:{}{proto}", c.host, c.port)
}

pub(crate) fn print_discovery(d: &clarypt_net::discover::Discovery) {
    use clarypt_net::discover::SourceState;
    println!(
        "{}: {} endpoints found, none scanned",
        d.domain,
        d.candidates.len()
    );
    if d.null_mx {
        println!("The domain accepts no mail (null MX).");
    }
    if !d.candidates.is_empty() {
        let width = d
            .candidates
            .iter()
            .map(|c| c.host.len())
            .max()
            .unwrap_or(4)
            .max(4);
        println!();
        println!(
            "  {:<width$}  {:>5}  {:<12}  {:<16}  Next",
            "Host", "Port", "Service", "Found in"
        );
        for c in &d.candidates {
            let mut found: Vec<&str> = c
                .sources
                .iter()
                .map(|s| if s.starts_with("ct:") { "CT" } else { "DNS" })
                .collect();
            found.dedup();
            let next = if !c.supported {
                "Not supported by the scanner yet".to_owned()
            } else if c.resolves == Some(false) {
                "No address in DNS".to_owned()
            } else if !c.in_domain {
                format!(
                    "Outside {}. Test only with its owner's permission: {}",
                    d.domain,
                    scan_command(c)
                )
            } else {
                scan_command(c)
            };
            println!(
                "  {:<width$}  {:>5}  {:<12}  {:<16}  {next}",
                c.host,
                c.port,
                c.service,
                found.join(", ")
            );
        }
    }
    if !d.wildcards.is_empty() {
        println!();
        println!(
            "Wildcard certificates hide some host names: *.{}",
            d.wildcards.join(", *.")
        );
    }
    for s in &d.sources {
        match s.state {
            SourceState::Failed => println!(
                "Could not read {}: {}",
                s.source,
                s.detail.as_deref().unwrap_or("no detail")
            ),
            SourceState::Found | SourceState::Empty if s.detail.is_some() => {
                println!("{}: {}", s.source, s.detail.as_deref().unwrap_or_default());
            }
            _ => {}
        }
    }
}

pub(crate) fn print_hsts(h: &HstsCheck) {
    let text = match &h.result {
        HstsResult::Set { policy } => {
            let mut parts = vec![format!(
                "max-age={} ({})",
                policy.max_age,
                clarypt_net::http::age_text(policy.max_age)
            )];
            if policy.include_subdomains {
                parts.push("includeSubDomains".to_owned());
            }
            if policy.preload {
                parts.push("preload".to_owned());
            }
            parts.join(", ")
        }
        HstsResult::Off => "turned off (max-age=0)".to_owned(),
        HstsResult::Missing => "not set".to_owned(),
        HstsResult::Invalid { reason } => format!("ignored by browsers: {reason}"),
        HstsResult::NotChecked { reason } => format!("not checked: {reason}"),
    };
    let status = h.status.map(|s| format!("  HTTP {s}")).unwrap_or_default();
    println!("{}{status}", h.url);
    println!("  {:<14}{text}", "HSTS");
    println!();
}

fn version_name(v: TlsVersion) -> &'static str {
    match v {
        TlsVersion::Ssl3 => "SSL 3.0",
        TlsVersion::Tls10 => "TLS 1.0",
        TlsVersion::Tls11 => "TLS 1.1",
        TlsVersion::Tls12 => "TLS 1.2",
        TlsVersion::Tls13 => "TLS 1.3",
    }
}

pub(crate) fn print_tls(r: &TlsReport) {
    let via = r
        .starttls
        .map(|p| format!(" via STARTTLS ({p:?})"))
        .unwrap_or_default();
    let family = r.family.map(|f| format!("  {}", f.label())).unwrap_or_default();
    let addr = r.addr.map(|a| format!(" {}", a.ip())).unwrap_or_default();
    println!("{}:{}{via}{family}{addr}", r.host, r.port);
    if !r.reachable() {
        for e in &r.errors {
            println!("  Not assessed: {e}");
        }
        if r.errors.is_empty() {
            println!("  Not assessed: no TLS version answered");
        }
        println!();
        return;
    }
    let on: Vec<&str> = r
        .versions
        .iter()
        .filter(|v| v.support == VersionSupport::Supported)
        .map(|v| version_name(v.version))
        .collect();
    println!("  {:<14}{}", "Versions", on.join(", "));
    let suites: usize = r.suites.iter().map(|s| s.accepted.len()).sum();
    println!("  {:<14}{suites} accepted", "Cipher suites");
    let pq: Vec<String> = r
        .groups
        .iter()
        .filter(|g| clarypt_core::NamedGroup::by_code(g.group).is_some_and(|n| n.is_post_quantum()))
        .filter_map(|g| {
            g.state.map(|s| match s {
                EvidenceState::Completed | EvidenceState::Authenticated => format!("{} (completed)", g.name),
                _ => format!("{} (selected, not confirmed)", g.name),
            })
        })
        .collect();
    let pq_line = if pq.is_empty() {
        "none".to_owned()
    } else {
        pq.join(", ")
    };
    println!("  {:<14}{pq_line}", "Post-quantum");
    for c in r.certificates.iter().filter(|c| c.position == 0) {
        println!(
            "  {:<14}{}, signed {}, expires {}",
            "Certificate",
            c.cert.key.algorithm,
            c.cert.signature.algorithm,
            date(c.cert.not_after)
        );
    }
    for chain in &r.chains {
        let trust = match chain.trust.outcome {
            TrustOutcome::Trusted => "trusted",
            TrustOutcome::UnknownIssuer => "not trusted: unknown issuer",
            TrustOutcome::Expired => "not trusted: expired",
            TrustOutcome::NotYetValid => "not trusted: not yet valid",
            TrustOutcome::NameMismatch => "not trusted: wrong name",
            TrustOutcome::BadSignature => "not trusted: bad signature",
            TrustOutcome::WrongPurpose => "not trusted: not for TLS servers",
            TrustOutcome::UnsupportedAlgorithm => "untested: algorithm not supported by the verifier",
            TrustOutcome::Invalid => "not trusted: invalid chain",
            TrustOutcome::NotChecked => "not checked",
        };
        println!("  {:<14}{trust} ({})", "Trust", chain.trust.store);
    }
    for m in &r.client_auth {
        let line = match m.state {
            clarypt_net::mtls::ClientCertState::Requested if m.parsed => format!(
                "requested on {}, {} signature schemes, {} CA names",
                m.tls_version,
                m.signature_schemes.len(),
                m.ca_count
            ),
            clarypt_net::mtls::ClientCertState::Requested => {
                format!("requested on {}, not read", m.tls_version)
            }
            clarypt_net::mtls::ClientCertState::NotRequested => format!("not requested on {}", m.tls_version),
            clarypt_net::mtls::ClientCertState::NotTested => format!("not tested on {}", m.tls_version),
        };
        println!("  {:<14}{line}", "Client certs");
    }
    for e in &r.errors {
        println!("  Partly assessed: {e}");
    }
    println!();
}

pub(crate) fn print_ssh(s: &SshServer, kex: &[KexEvidence]) {
    println!("SSH {}  {}  {}", s.addr.port(), s.addr.ip(), s.ident.software);
    let offered: Vec<&str> = s
        .kexinit
        .kex
        .iter()
        .filter(|k| !clarypt_core::ssh::KEX_PSEUDO.contains(&k.as_str()))
        .take(3)
        .map(String::as_str)
        .collect();
    println!("  {:<14}{}", "Key exchange", offered.join(", "));
    let pq: Vec<String> = kex
        .iter()
        .filter(|e| {
            clarypt_core::ssh::SshAlgorithm::status_of(clarypt_core::ssh::SshKind::Kex, &e.name)
                == clarypt_core::QuantumStatus::Hybrid
        })
        .map(|e| match e.state {
            EvidenceState::Completed => format!("{} (completed)", e.name),
            _ => format!("{} (offered, not confirmed)", e.name),
        })
        .collect();
    let pq_line = if pq.is_empty() {
        "none".to_owned()
    } else {
        pq.join(", ")
    };
    println!("  {:<14}{pq_line}", "Post-quantum");
    println!();
}

pub(crate) fn print_findings(findings: &[Finding]) {
    match findings.len() {
        0 => {
            println!("No findings");
            return;
        }
        1 => println!("1 finding"),
        n => println!("{n} findings"),
    }
    for f in findings {
        let level = match f.severity {
            Severity::Info => "Info",
            Severity::Low => "Low",
            Severity::Medium => "Medium",
            Severity::High => "High",
            Severity::Critical => "Critical",
        };
        let track = if f.class == FindingClass::EcosystemBlocked {
            " (track only)"
        } else {
            ""
        };
        println!("  {level:<10}{}{track}", f.title);
        if !f.items.is_empty() {
            let shown: Vec<&str> = f.items.iter().take(6).map(String::as_str).collect();
            let more = f.items.len().saturating_sub(shown.len());
            let tail = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            println!("  {:<10}{}{tail}", "", shown.join(", "));
        }
        println!("  {:<10}Fix: {}", "", f.fix);
    }
}

/// Unix seconds to YYYY-MM-DD (UTC), without a date library.
pub(crate) fn date(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(1_798_675_200), "2026-12-31");
        assert_eq!(date(951_782_400), "2000-02-29");
    }

    #[test]
    fn durations() {
        assert_eq!(duration(86_400), "1 day");
        assert_eq!(duration(172_800), "2 days");
        assert_eq!(duration(3_600), "1 hour");
        assert_eq!(duration(7_200), "2 hours");
        assert_eq!(duration(300), "300 seconds");
    }
}
