use std::process::ExitCode;
use std::time::Duration;

use clarypt_core::{FindingClass, Severity};
use clarypt_egress::Policy;
use clarypt_net::cbom::Bom;
use clarypt_net::findings::sort;
use clarypt_net::{
    Finding, HstsCheck, KexEvidence, SshServer, TlsOptions, TlsReport, check_hsts, confirm_ssh,
    hsts_findings, legs_findings, probe_ssh, scan_tls_legs, ssh_findings,
};
use clarypt_tls::Starttls;
use serde::Serialize;

use crate::args::{
    CapabilitiesArgs, CodeArgs, DiscoverArgs, DomainArgs, IkeArgs, Level, MailArgs, OidcArgs, SamlArgs,
    ScanArgs, split_target,
};
use crate::format::{
    print_code, print_discovery, print_dnssec, print_findings, print_hsts, print_ike, print_mail, print_oidc,
    print_saml, print_ssh, print_tls,
};
use crate::sarif;

#[derive(Serialize)]
struct Output<'a> {
    /// One report per address family scanned.
    tls: &'a [TlsReport],
    /// Read once per host on HTTPS (port 443, no STARTTLS).
    #[serde(skip_serializing_if = "Option::is_none")]
    hsts: Option<&'a HstsCheck>,
    ssh: Option<&'a SshServer>,
    ssh_kex: &'a [KexEvidence],
    ssh_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic: Option<&'a clarypt_net::quic::QuicReport>,
    findings: &'a [Finding],
}

#[derive(Serialize)]
struct MailOutput<'a> {
    posture: &'a clarypt_net::mail::MailPosture,
    /// TLS on port 25, per MX host, when scanned.
    tls: &'a [TlsReport],
    findings: &'a [Finding],
}

#[derive(Serialize)]
struct DnssecOutput<'a> {
    #[serde(flatten)]
    posture: &'a clarypt_net::dnssec::DnssecPosture,
    findings: &'a [Finding],
}

#[derive(Serialize)]
struct OidcOutput<'a> {
    #[serde(flatten)]
    posture: &'a clarypt_net::oidc::OidcPosture,
    findings: &'a [Finding],
}

#[derive(Serialize)]
struct SamlOutput<'a> {
    #[serde(flatten)]
    posture: &'a clarypt_net::saml::SamlPosture,
    findings: &'a [Finding],
}

#[derive(Serialize)]
struct IkeOutput<'a> {
    #[serde(flatten)]
    report: &'a clarypt_net::IkeReport,
    findings: &'a [Finding],
}

pub(crate) fn capabilities(args: &CapabilitiesArgs) -> ExitCode {
    if args.json {
        return if print_json(&clarypt_net::capability::matrix()) {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(2)
        };
    }
    print!("{}", clarypt_net::capability::markdown());
    if !args.markdown {
        if cfg!(feature = "openssl") {
            println!("\nThis build has the OpenSSL engine.");
        } else {
            println!(
                "\nThis build has no OpenSSL engine: groups only OpenSSL completes report \"selected, not confirmed\"."
            );
        }
    }
    ExitCode::SUCCESS
}

pub(crate) fn code(args: &CodeArgs, cbom_1_7: bool) -> ExitCode {
    let offline_key = match crate::offline_key::load_for_bundle(args.offline_key.as_deref()) {
        Ok(k) => k,
        Err(code) => return code,
    };
    let policy_rules = match args.policy.as_deref() {
        Some(path) => {
            let text = match std::fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Could not read policy file {}: {e}", path.display());
                    return ExitCode::from(2);
                }
            };
            let rules: clarypt_core::policy::PolicyRules = match serde_json::from_str(&text) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Could not parse policy JSON {}: {e}", path.display());
                    return ExitCode::from(2);
                }
            };
            if let Err(msg) = rules.validate() {
                eprintln!("Invalid policy {}: {msg}", path.display());
                return ExitCode::from(2);
            }
            let skipped = code_skipped_rules(&rules);
            if !skipped.is_empty() {
                eprintln!(
                    "Not assessed in a code scan: {}. These policy rules need a scan of a live endpoint.",
                    skipped.join(", ")
                );
            }
            Some(rules)
        }
        None => None,
    };

    let roots: Vec<&std::path::Path> = args.folders.iter().map(std::path::PathBuf::as_path).collect();
    let scan = match clarypt_code::scan(&roots, &clarypt_code::Limits::default()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Could not load the rules: {e}");
            return ExitCode::from(2);
        }
    };
    let c = &scan.coverage;
    if c.roots.is_empty() {
        eprintln!("None of these folders exist: {}", c.missing_roots.join(", "));
        return ExitCode::from(2);
    }

    let code_findings = clarypt_code::findings(&scan);
    let policy_violations = match &policy_rules {
        Some(rules) => {
            let algorithms = scan
                .uses
                .iter()
                .map(|u| u.algorithm.to_string())
                .collect::<Vec<_>>();
            let eval_asset = clarypt_core::policy::EvalAsset {
                id: "repository".into(),
                name: c.roots.join(", "),
                algorithms,
                ..Default::default()
            };
            let eval_findings = code_findings
                .iter()
                .map(|f| clarypt_core::policy::EvalFinding {
                    id: f.control.to_owned(),
                    asset_name: c.roots.join(", "),
                    control: f.control.to_owned(),
                    title: f.title.clone(),
                    severity: f.severity,
                })
                .collect::<Vec<_>>();
            clarypt_core::policy::evaluate(rules, &[eval_asset], &eval_findings).violations
        }
        None => Vec::new(),
    };

    if let Some(path) = args.cbom.as_deref() {
        let doc = clarypt_code::cbom(
            &scan,
            &uuid::Uuid::new_v4().to_string(),
            &clarypt_net::cbom::rfc3339(unix_now()),
        );
        if let Err(e) = write_json(path, &doc, cbom_1_7) {
            eprintln!("Could not write the CBOM to {}: {e}", path.display());
            return ExitCode::from(2);
        }
    }
    if let Some(path) = args.sarif.as_deref() {
        let doc = sarif::from_code(&scan, &policy_violations);
        if let Err(e) = write_plain_json(path, &doc) {
            eprintln!("Could not write SARIF to {}: {e}", path.display());
            return ExitCode::from(2);
        }
    }
    if let Some(path) = args.offline_bundle.as_deref() {
        let bundle = build_code_offline_bundle(&c.roots, &code_findings);
        if let Err(code) = crate::offline_key::write_signed(path, offline_key.as_ref(), bundle) {
            return code;
        }
    }
    if args.json {
        if !print_json(&scan) {
            return ExitCode::from(2);
        }
    } else if args.sarif.as_deref().is_none_or(|p| p.as_os_str() != "-") {
        print_code(&scan);
        if !policy_violations.is_empty() {
            println!("\nPolicy violations ({}):", policy_violations.len());
            for v in &policy_violations {
                println!("  [{}] {}: {}", v.rule, v.target, v.message);
            }
        }
    }

    let replace = scan.uses.iter().any(|u| u.level == 0)
        || !scan.keys.is_empty()
        || scan.dependencies.iter().any(|d| {
            matches!(
                d.state,
                clarypt_code::PqState::Replace | clarypt_code::PqState::Upgrade
            )
        })
        || scan.iac_findings.iter().any(|i| i.severity >= Severity::Medium);
    let above_fail_on = args.fail_on.is_some_and(|level| {
        let min = Severity::from(level);
        code_findings.iter().any(|f| f.severity >= min) || policy_violations.iter().any(|v| v.severity >= min)
    });
    let policy_failed = !policy_violations.is_empty() && args.fail_on.is_none();
    if (args.fail && replace) || above_fail_on || policy_failed {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// Policy rules about live endpoints (TLS versions, key exchange, certificate
/// lifetime, key sizes) that a code scan cannot check.
fn code_skipped_rules(rules: &clarypt_core::policy::PolicyRules) -> Vec<&'static str> {
    [
        ("min_tls_version", rules.min_tls_version.is_some()),
        ("require_pq_kex", rules.require_pq_kex),
        ("max_cert_lifetime_days", rules.max_cert_lifetime_days.is_some()),
        ("min_rsa_bits", rules.min_rsa_bits.is_some()),
        ("min_ec_bits", rules.min_ec_bits.is_some()),
    ]
    .into_iter()
    .filter_map(|(name, set)| set.then_some(name))
    .collect()
}

/// Exit 1 when a fix-now finding is at or above `fail_on`, else 0. Callers
/// return 2 first when nothing was assessed.
fn exit_code(fail_on: Option<Level>, findings: &[Finding]) -> ExitCode {
    if let Some(level) = fail_on {
        let min = Severity::from(level);
        if findings
            .iter()
            .any(|f| f.class == FindingClass::FixNow && f.severity >= min)
        {
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn print_json<T: Serialize>(value: &T) -> bool {
    match serde_json::to_string_pretty(value) {
        Ok(s) => {
            println!("{s}");
            true
        }
        Err(e) => {
            eprintln!("Could not write JSON: {e}");
            false
        }
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

pub(crate) async fn dnssec(args: DomainArgs, cbom_1_7: bool) -> ExitCode {
    let p = clarypt_net::dnssec::dnssec_posture(&args.domain).await;
    let mut findings = clarypt_net::dnssec_findings(&p);
    sort(&mut findings);
    let assessed = p.assessed();
    if !write_cbom(args.cbom.as_deref(), assessed, cbom_1_7, |b| b.dnssec(&p)) {
        return ExitCode::from(2);
    }
    if args.json {
        if !print_json(&DnssecOutput {
            posture: &p,
            findings: &findings,
        }) {
            return ExitCode::from(2);
        }
    } else {
        print_dnssec(&p);
        if assessed {
            print_findings(&findings);
        } else {
            println!("Nothing was assessed, so there are no results.");
        }
    }

    if !assessed {
        return ExitCode::from(2);
    }
    exit_code(args.fail_on, &findings)
}

pub(crate) async fn oidc(args: OidcArgs, cbom_1_7: bool) -> ExitCode {
    use clarypt_net::oidc::normalise_url;
    let issuer = match args.issuer.as_deref().map(normalise_url).transpose() {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let jwks = match args.jwks.as_deref().map(normalise_url).transpose() {
        Ok(j) => j,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let p = clarypt_net::oidc::oidc_posture(&Policy::internet(), issuer.as_deref(), jwks.as_deref()).await;
    let mut findings = clarypt_net::oidc_findings(&p, unix_now());
    sort(&mut findings);
    let assessed = p.assessed();
    if !write_cbom(args.cbom.as_deref(), assessed, cbom_1_7, |b| b.oidc(&p)) {
        return ExitCode::from(2);
    }
    if args.json {
        if !print_json(&OidcOutput {
            posture: &p,
            findings: &findings,
        }) {
            return ExitCode::from(2);
        }
    } else {
        print_oidc(&p);
        if assessed {
            print_findings(&findings);
        } else {
            println!("Nothing was assessed, so there are no results.");
        }
    }

    if !assessed {
        return ExitCode::from(2);
    }
    exit_code(args.fail_on, &findings)
}

pub(crate) async fn saml(args: SamlArgs, cbom_1_7: bool) -> ExitCode {
    let url = match clarypt_net::oidc::normalise_url(&args.url) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let p = clarypt_net::saml::saml_posture(&Policy::internet(), &url).await;
    let mut findings = p
        .metadata
        .as_ref()
        .map(|m| clarypt_net::saml_findings(m, unix_now()))
        .unwrap_or_default();
    sort(&mut findings);
    let assessed = p.metadata.is_some();
    if !write_cbom(args.cbom.as_deref(), assessed, cbom_1_7, |b| {
        if let Some(m) = &p.metadata {
            b.saml(m);
        }
    }) {
        return ExitCode::from(2);
    }
    if args.json {
        if !print_json(&SamlOutput {
            posture: &p,
            findings: &findings,
        }) {
            return ExitCode::from(2);
        }
    } else {
        print_saml(&p);
        if assessed {
            print_findings(&findings);
        } else {
            println!("Nothing was assessed, so there are no results.");
        }
    }

    if !assessed {
        return ExitCode::from(2);
    }
    exit_code(args.fail_on, &findings)
}

pub(crate) async fn ike(args: IkeArgs, cbom_1_7: bool) -> ExitCode {
    let Some((host, port)) = split_target(&args.target) else {
        eprintln!("Target must be a host name or IP address, with an optional :port.");
        return ExitCode::from(2);
    };
    let opts = clarypt_net::IkeOptions {
        port: port.unwrap_or(500),
        pause: Duration::from_millis(args.pause_ms),
        ..Default::default()
    };
    let r = clarypt_net::scan_ike(&Policy::internet(), &host, &opts).await;
    let mut findings = clarypt_net::ike_findings(&r);
    sort(&mut findings);
    let assessed = r.assessed();
    if !write_cbom(args.cbom.as_deref(), assessed, cbom_1_7, |b| b.ike(&r)) {
        return ExitCode::from(2);
    }
    if args.json {
        if !print_json(&IkeOutput {
            report: &r,
            findings: &findings,
        }) {
            return ExitCode::from(2);
        }
    } else {
        print_ike(&r);
        if assessed {
            print_findings(&findings);
        } else {
            println!("Nothing was assessed, so there are no results.");
        }
    }

    if !assessed {
        return ExitCode::from(2);
    }
    exit_code(args.fail_on, &findings)
}

pub(crate) async fn mail(args: MailArgs) -> ExitCode {
    let mut p = match clarypt_net::mail::mail_posture(&args.domain).await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut findings = clarypt_net::mail_findings(&p);
    let mut tls = Vec::new();
    if args.scan {
        let policy = Policy::internet();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // One host at a time: MX hosts often share an operator that limits
        // connections per client, and parallel scans then lose coverage.
        let mut per_host = Vec::new();
        for host in p.mx.iter().map(|h| h.host.clone()).collect::<Vec<_>>() {
            let mut opts = TlsOptions::new(25);
            opts.starttls = Some(Starttls::Smtp);
            opts.pause = Duration::from_millis(args.pause_ms);
            let legs = scan_tls_legs(&policy, &host, &opts).await;
            clarypt_net::mail::check_dane(&mut p, &host, &legs, now);
            per_host.push((host, legs_findings(&legs)));
            tls.extend(legs);
        }
        // DANE results changed, so the mail findings are recomputed.
        findings = clarypt_net::mail_findings(&p);
        findings.extend(merge_hosts(per_host));
    }
    sort(&mut findings);
    let assessed = p.null_mx || !p.mx.is_empty();

    if args.json {
        let out = MailOutput {
            posture: &p,
            tls: &tls,
            findings: &findings,
        };
        if !print_json(&out) {
            return ExitCode::from(2);
        }
    } else {
        print_mail(&p);
        for r in &tls {
            print_tls(r);
        }
        if assessed {
            print_findings(&findings);
        } else {
            println!("Nothing was assessed, so there are no results.");
        }
    }

    if !assessed {
        return ExitCode::from(2);
    }
    exit_code(args.fail_on, &findings)
}

/// One finding per control across MX hosts, each item naming its host.
fn merge_hosts(per_host: Vec<(String, Vec<Finding>)>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for (host, fs) in per_host {
        for mut f in fs {
            f.items = f.items.iter().map(|i| format!("{i} on {host}")).collect();
            match out.iter_mut().find(|o| o.control == f.control) {
                Some(o) => {
                    o.severity = o.severity.max(f.severity);
                    o.items.extend(f.items);
                }
                None => out.push(f),
            }
        }
    }
    out
}

pub(crate) async fn discover(args: DiscoverArgs) -> ExitCode {
    let opts = clarypt_net::discover::DiscoverOptions {
        ct: !args.no_ct,
        resolve: true,
    };
    let d = match clarypt_net::discover::discover(&args.domain, opts).await {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if args.json {
        return if print_json(&d) {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(2)
        };
    }
    print_discovery(&d);
    ExitCode::SUCCESS
}

pub(crate) async fn scan(args: ScanArgs, cbom_1_7: bool) -> ExitCode {
    let offline_key = match crate::offline_key::load_for_bundle(args.offline_key.as_deref()) {
        Ok(k) => k,
        Err(code) => return code,
    };
    let Some((host, port)) = split_target(&args.target) else {
        eprintln!("Target must be a host name or IP address, with an optional :port.");
        return ExitCode::from(2);
    };
    let policy = if args.allow_ranges.is_empty() {
        Policy::internet()
    } else {
        let ranges: Vec<&str> = args.allow_ranges.iter().map(String::as_str).collect();
        match Policy::lan(&ranges) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Bad --allow-range: {e}");
                return ExitCode::from(2);
            }
        }
    };

    let mut findings = Vec::new();
    let mut assessed = false;

    let tls = if args.no_tls {
        Vec::new()
    } else {
        let starttls = args.starttls.map(Starttls::from);
        let mut opts = TlsOptions::new(port.unwrap_or_else(|| starttls.map_or(443, Starttls::default_port)));
        opts.starttls = starttls;
        opts.pause = Duration::from_millis(args.pause_ms);
        let legs = scan_tls_legs(&policy, &host, &opts).await;
        assessed |= legs.iter().any(TlsReport::reachable);
        findings.extend(legs_findings(&legs));
        legs
    };

    let hsts = if opts_https(&args, port) && tls.iter().any(TlsReport::reachable) {
        let h = check_hsts(&policy, &host, 443).await;
        findings.extend(hsts_findings(&h));
        Some(h)
    } else {
        None
    };

    let mut ssh_kex = Vec::new();
    let (ssh, ssh_error) = match args.ssh {
        None => (None, None),
        Some(p) => {
            match probe_ssh(&policy, &host, p, Duration::from_secs(5), Duration::from_secs(10)).await {
                Ok(s) => {
                    assessed = true;
                    ssh_kex = confirm_ssh(
                        &policy,
                        &s,
                        Duration::from_secs(5),
                        Duration::from_secs(10),
                        Duration::from_millis(args.pause_ms),
                    )
                    .await;
                    findings.extend(ssh_findings(&s, &ssh_kex));
                    (Some(s), None)
                }
                Err(e) => (None, Some(e.to_string())),
            }
        }
    };
    let mut quic_report = None;
    if args.quic {
        let q = clarypt_net::quic::probe_quic(&host, port.unwrap_or(443), &policy).await;
        assessed |= q.answered;
        findings.extend(clarypt_net::quic::quic_findings(&q));
        quic_report = Some(q);
    }

    sort(&mut findings);

    if !write_cbom(args.cbom.as_deref(), assessed, cbom_1_7, |b| {
        b.tls(&tls);
        if let Some(s) = &ssh {
            b.ssh(s);
        }
    }) {
        return ExitCode::from(2);
    }

    if args.json {
        let out = Output {
            tls: &tls,
            hsts: hsts.as_ref(),
            ssh: ssh.as_ref(),
            ssh_kex: &ssh_kex,
            ssh_error: ssh_error.clone(),
            quic: quic_report.as_ref(),
            findings: &findings,
        };
        if !print_json(&out) {
            return ExitCode::from(2);
        }
    } else {
        for r in &tls {
            print_tls(r);
        }
        if let Some(h) = &hsts {
            print_hsts(h);
        }
        if let Some(s) = &ssh {
            print_ssh(s, &ssh_kex);
        }
        if let Some(q) = &quic_report {
            if q.answered {
                let listed: Vec<String> = q.versions.iter().map(|v| format!("0x{v:08x}")).collect();
                println!(
                    "QUIC {}:{}: offers versions {}",
                    q.host,
                    q.port,
                    listed.join(", ")
                );
            } else {
                println!(
                    "QUIC {}:{}: not assessed ({})",
                    q.host,
                    q.port,
                    q.detail.as_deref().unwrap_or("no answer")
                );
            }
        }
        if let Some(e) = &ssh_error {
            println!("SSH: {e}");
        }
        if assessed {
            print_findings(&findings);
        } else {
            println!("Nothing was assessed, so there are no results.");
        }
    }

    // An empty SARIF file or bundle would read as "no findings".
    if !assessed {
        if args.sarif.is_some() {
            eprintln!("No SARIF written: nothing was assessed.");
        }
        if args.offline_bundle.is_some() {
            eprintln!("No offline bundle written: nothing was assessed.");
        }
        return ExitCode::from(2);
    }
    if let Some(path) = args.sarif.as_deref() {
        let doc = sarif::from_findings(&args.target, &findings);
        if let Err(e) = write_plain_json(path, &doc) {
            eprintln!("Could not write SARIF to {}: {e}", path.display());
            return ExitCode::from(2);
        }
    }
    if let Some(path) = args.offline_bundle.as_deref() {
        let bundle = build_scan_offline_bundle(&args.target, &findings);
        if let Err(code) = crate::offline_key::write_signed(path, offline_key.as_ref(), bundle) {
            return code;
        }
    }

    exit_code(args.fail_on, &findings)
}

/// HSTS is read only for a plain HTTPS scan on port 443.
fn opts_https(args: &ScanArgs, port: Option<u16>) -> bool {
    !args.no_tls && args.starttls.is_none() && port.unwrap_or(443) == 443
}

/// Writes the CBOM when `--cbom` was given. False when it could not be written.
/// Nothing is written when nothing was assessed: an empty CBOM would read as
/// "no cryptography found".
fn write_cbom(
    path: Option<&std::path::Path>,
    assessed: bool,
    cbom_1_7: bool,
    bom: impl FnOnce(&mut Bom),
) -> bool {
    let Some(path) = path else {
        return true;
    };
    if !assessed {
        eprintln!("No CBOM written: nothing was assessed.");
        return true;
    }
    let mut b = Bom::new();
    bom(&mut b);
    let v = b.finish(
        &uuid::Uuid::new_v4().to_string(),
        &clarypt_net::cbom::rfc3339(unix_now()),
    );
    if let Err(e) = write_json(path, &v, cbom_1_7) {
        eprintln!("Could not write the CBOM to {}: {e}", path.display());
        return false;
    }
    true
}

/// Writes a JSON document without CycloneDX upgrading (used for SARIF).
pub(crate) fn write_plain_json(path: &std::path::Path, value: &serde_json::Value) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(value).map_err(std::io::Error::other)?;
    if path.as_os_str() == "-" {
        println!("{text}");
        Ok(())
    } else {
        std::fs::write(path, text + "\n")
    }
}

/// Writes a CBOM, as CycloneDX 1.7 when --cbom-spec 1.7 was given.
fn write_json(path: &std::path::Path, bom: &serde_json::Value, cbom_1_7: bool) -> std::io::Result<()> {
    let text = if cbom_1_7 {
        let mut v = bom.clone();
        clarypt_core::cyclonedx::upgrade_to_1_7(&mut v);
        serde_json::to_string_pretty(&v)
    } else {
        serde_json::to_string_pretty(bom)
    }
    .map_err(std::io::Error::other)?;
    if path.as_os_str() == "-" {
        println!("{text}");
        Ok(())
    } else {
        std::fs::write(path, text + "\n")
    }
}

fn build_code_offline_bundle(
    roots: &[String],
    findings: &[Finding],
) -> Result<clarypt_core::offline::OfflineBundle, serde_json::Error> {
    let target = roots.first().cloned().unwrap_or_else(|| "codebase".to_owned());
    let assets = vec![clarypt_core::offline::OfflineAsset {
        identifier: target.clone(),
        kind: Some("manual".into()),
        port: None,
        service: None,
    }];
    let mapped = findings
        .iter()
        .map(|f| clarypt_core::offline::OfflineFinding {
            asset: target.clone(),
            control: f.control.to_owned(),
            severity: f.severity,
            title: f.title.clone(),
            items: f.items.clone(),
            fix: f.fix.to_owned(),
        })
        .collect();
    clarypt_core::offline::OfflineBundle::build(
        clarypt_net::cbom::rfc3339(unix_now()),
        "code",
        &target,
        assets,
        mapped,
    )
}

fn build_scan_offline_bundle(
    target: &str,
    findings: &[Finding],
) -> Result<clarypt_core::offline::OfflineBundle, serde_json::Error> {
    let (host, port) = split_target(target).unwrap_or_else(|| (target.to_owned(), None));
    let assets = vec![clarypt_core::offline::OfflineAsset {
        identifier: host.clone(),
        kind: Some("hostname".into()),
        port,
        service: None,
    }];
    let mapped = findings
        .iter()
        .map(|f| clarypt_core::offline::OfflineFinding {
            asset: host.clone(),
            control: f.control.to_owned(),
            severity: f.severity,
            title: f.title.clone(),
            items: f.items.clone(),
            fix: f.fix.to_owned(),
        })
        .collect();
    clarypt_core::offline::OfflineBundle::build(
        clarypt_net::cbom::rfc3339(unix_now()),
        "scan",
        target,
        assets,
        mapped,
    )
}

pub(crate) fn binary(args: &crate::args::BinaryArgs, cbom_1_7: bool) -> ExitCode {
    let offline_key = match crate::offline_key::load_for_bundle(args.offline_key.as_deref()) {
        Ok(k) => k,
        Err(code) => return code,
    };
    let scan = match clarypt_code::binary::scan_paths(&args.paths) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Could not scan binary paths: {e}");
            return ExitCode::from(2);
        }
    };
    for u in &scan.unread {
        eprintln!("Not read: {} ({})", u.path, u.reason);
    }
    for t in &scan.truncated {
        eprintln!("Only the first part was read: {t}");
    }
    // Nothing recognised means nothing was assessed: no outputs that would
    // read as "no findings".
    if scan.files_scanned == 0 {
        eprintln!("Nothing was assessed: no binary or uncompressed image archive was found.");
        return ExitCode::from(2);
    }
    let name = args
        .paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if let Some(path) = args.cbom.as_deref() {
        let doc = clarypt_code::binary::cbom_for(&scan);
        if let Err(e) = write_json(path, &doc, cbom_1_7) {
            eprintln!("Could not write the CBOM to {}: {e}", path.display());
            return ExitCode::from(2);
        }
    }
    if let Some(path) = args.sarif.as_deref() {
        let doc = sarif::from_findings(&name, &scan.findings);
        if let Err(e) = write_plain_json(path, &doc) {
            eprintln!("Could not write SARIF to {}: {e}", path.display());
            return ExitCode::from(2);
        }
    }
    if let Some(path) = args.offline_bundle.as_deref() {
        let (assets, mapped) = binary_bundle_parts(&scan);
        let bundle = clarypt_core::offline::OfflineBundle::build(
            clarypt_net::cbom::rfc3339(unix_now()),
            "code",
            &name,
            assets,
            mapped,
        );
        if let Err(code) = crate::offline_key::write_signed(path, offline_key.as_ref(), bundle) {
            return code;
        }
    }
    if args.json {
        if !print_json(&scan) {
            return ExitCode::from(2);
        }
    } else if args.sarif.as_deref().is_none_or(|p| p.as_os_str() != "-") {
        println!(
            "Scanned {} binary/archive artifact(s); {} finding(s).",
            scan.files_scanned,
            scan.findings.len()
        );
        print_findings(&scan.findings);
    }
    exit_code(args.fail_on, &scan.findings)
}

/// One asset per scanned artifact, and each finding split by the artifact
/// its items name (`<path>: ...`), so no finding points at a made-up asset.
fn binary_bundle_parts(
    scan: &clarypt_code::binary::BinaryScan,
) -> (
    Vec<clarypt_core::offline::OfflineAsset>,
    Vec<clarypt_core::offline::OfflineFinding>,
) {
    let assets = scan
        .artifacts
        .iter()
        .map(|a| clarypt_core::offline::OfflineAsset {
            identifier: a.path.clone(),
            kind: Some("repository".into()),
            port: None,
            service: None,
        })
        .collect();
    let mut mapped = Vec::new();
    for f in &scan.findings {
        for a in &scan.artifacts {
            let prefix = format!("{}: ", a.path);
            let items: Vec<String> = f
                .items
                .iter()
                .filter(|i| i.starts_with(&prefix))
                .cloned()
                .collect();
            if items.is_empty() {
                continue;
            }
            mapped.push(clarypt_core::offline::OfflineFinding {
                asset: a.path.clone(),
                control: f.control.to_owned(),
                severity: f.severity,
                title: f.title.clone(),
                items,
                fix: f.fix.to_owned(),
            });
        }
    }
    (assets, mapped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_checksummed_offline_bundle() -> Result<(), Box<dyn std::error::Error>> {
        let parsed = build_scan_offline_bundle("internal.example.local:443", &[])?;
        assert!(parsed.verify_digest());
        assert_eq!(parsed.source_kind, "scan");
        assert_eq!(parsed.assets[0].port, Some(443));
        Ok(())
    }

    #[test]
    fn binary_bundle_findings_name_scanned_artifacts() {
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(b"\0OpenSSL 1.1.1w  11 Sep 2023\0");
        let a = clarypt_code::binary::scan_bytes("bin/app", &elf);
        let b = clarypt_code::binary::scan_bytes("bin/tool", &elf);
        let findings = clarypt_code::binary::findings_for(&[a.clone(), b.clone()]);
        let scan = clarypt_code::binary::BinaryScan {
            files_scanned: 2,
            artifacts: vec![a, b],
            findings,
            ..Default::default()
        };
        let (assets, mapped) = binary_bundle_parts(&scan);
        let ids: Vec<&str> = assets.iter().map(|a| a.identifier.as_str()).collect();
        assert_eq!(ids, vec!["bin/app", "bin/tool"]);
        assert_eq!(mapped.len(), 2);
        assert!(mapped.iter().all(|f| ids.contains(&f.asset.as_str())));
        assert!(mapped.iter().all(|f| f.items.len() == 1));
    }

    #[test]
    fn code_scans_name_the_rules_they_cannot_check() {
        let rules = clarypt_core::policy::PolicyRules {
            min_tls_version: Some("1.2".into()),
            require_pq_kex: true,
            denied_algorithms: vec!["md5".into()],
            ..Default::default()
        };
        assert_eq!(
            code_skipped_rules(&rules),
            vec!["min_tls_version", "require_pq_kex"]
        );
        assert!(code_skipped_rules(&clarypt_core::policy::PolicyRules::default()).is_empty());
    }
}
