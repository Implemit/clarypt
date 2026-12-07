//! `clarypt`: check servers for weak and quantum-vulnerable cryptography.

use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use clarypt_core::{EvidenceState, FindingClass, Severity, TlsVersion};
use clarypt_egress::Policy;
use clarypt_net::cbom::Bom;
use clarypt_net::findings::sort;
use clarypt_net::{
    Finding, HstsCheck, HstsResult, KexEvidence, SshServer, TlsOptions, TlsReport, check_hsts, confirm_ssh,
    hsts_findings, legs_findings, probe_ssh, scan_tls_legs, ssh_findings,
};
use clarypt_tls::{Starttls, TrustOutcome, VersionSupport};
use serde::Serialize;

#[derive(Parser, Debug)]
#[command(
    name = "clarypt",
    version,
    about = "Check servers for weak and quantum-vulnerable cryptography"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// CycloneDX version of --cbom files: 1.6 or 1.7.
    #[arg(long, global = true, value_name = "VERSION", default_value = "1.6",
          value_parser = clap::builder::PossibleValuesParser::new(clarypt_core::cyclonedx::SPEC_VERSIONS))]
    cbom_spec: String,
}

/// Set once from --cbom-spec: write CBOMs as CycloneDX 1.7.
static CBOM_1_7: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

#[derive(Subcommand, Debug)]
enum Command {
    /// Scan a server's TLS, and optionally its SSH.
    Scan(ScanArgs),
    /// List a domain's TLS endpoints from DNS and Certificate Transparency. Nothing is scanned.
    Discover(DiscoverArgs),
    /// Check a domain's inbound mail transport policy: MTA-STS, TLS-RPT and DANE.
    Mail(MailArgs),
    /// Check the DNSSEC algorithms, keys and DS records of a domain's zone.
    Dnssec(DomainArgs),
    /// Check an OpenID provider's discovery document and published signing keys.
    Oidc(OidcArgs),
    /// Check the keys, signature and expiry of a SAML metadata document.
    Saml(SamlArgs),
    /// Check which algorithms an IKEv2 VPN gateway accepts, over UDP.
    Ike(IkeArgs),
    /// List the cryptography a codebase uses: calls in Java, C#, Go, Python,
    /// JavaScript and TypeScript, and cryptography libraries in lock files and
    /// manifests. Files are read, never built or run.
    Code(CodeArgs),
    /// List which TLS groups and SSH key exchange methods this scanner can
    /// confirm, and what it does not assess.
    Capabilities(CapabilitiesArgs),
}

#[derive(clap::Args, Debug)]
struct CapabilitiesArgs {
    /// Print the result as JSON.
    #[arg(long, conflicts_with = "markdown")]
    json: bool,
    /// Print the Markdown page kept in docs/scanner-capabilities.md.
    #[arg(long)]
    markdown: bool,
}

#[derive(clap::Args, Debug)]
struct CodeArgs {
    /// Folders to read. Files in .gitignore, hidden folders and dependency folders are skipped.
    #[arg(required = true)]
    folders: Vec<std::path::PathBuf>,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
    /// Write a CycloneDX CBOM to this file (1.6, or see --cbom-spec). Use - for standard output.
    #[arg(long, value_name = "FILE")]
    cbom: Option<std::path::PathBuf>,
    /// Exit 1 when the code uses an algorithm to replace, holds a private key,
    /// or depends on a library version without post-quantum algorithms.
    #[arg(long)]
    fail: bool,
}

#[derive(clap::Args, Debug)]
struct IkeArgs {
    /// Host name or IP address, with an optional port (default 500): vpn.example.com, vpn.example.com:4500
    target: String,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
    /// Write a CycloneDX CBOM to this file (1.6, or see --cbom-spec). Use - for standard output.
    #[arg(long, value_name = "FILE")]
    cbom: Option<std::path::PathBuf>,
    /// Exit with code 1 when a fix-now finding is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    fail_on: Option<Level>,
    /// Pause between probes, in milliseconds.
    #[arg(long, default_value_t = 50)]
    pause_ms: u64,
}

#[derive(clap::Args, Debug)]
struct SamlArgs {
    /// Metadata URL, e.g. https://idp.example.com/metadata
    url: String,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
    /// Write a CycloneDX CBOM to this file (1.6, or see --cbom-spec). Use - for standard output.
    #[arg(long, value_name = "FILE")]
    cbom: Option<std::path::PathBuf>,
    /// Exit with code 1 when a fix-now finding is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    fail_on: Option<Level>,
}

#[derive(clap::Args, Debug)]
struct OidcArgs {
    /// Issuer URL, e.g. https://accounts.google.com
    #[arg(required_unless_present = "jwks")]
    issuer: Option<String>,
    /// Read this JWKS URL instead of the one discovery names.
    #[arg(long, value_name = "URL")]
    jwks: Option<String>,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
    /// Write a CycloneDX CBOM to this file (1.6, or see --cbom-spec). Use - for standard output.
    #[arg(long, value_name = "FILE")]
    cbom: Option<std::path::PathBuf>,
    /// Exit with code 1 when a fix-now finding is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    fail_on: Option<Level>,
}

#[derive(clap::Args, Debug)]
struct DomainArgs {
    /// Domain name, e.g. example.com
    domain: String,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
    /// Write a CycloneDX CBOM to this file (1.6, or see --cbom-spec). Use - for standard output.
    #[arg(long, value_name = "FILE")]
    cbom: Option<std::path::PathBuf>,
    /// Exit with code 1 when a fix-now finding is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    fail_on: Option<Level>,
}

#[derive(clap::Args, Debug)]
struct MailArgs {
    /// Domain name, e.g. example.com
    domain: String,
    /// Also scan each MX host's TLS on port 25 and match its certificates to DANE records.
    #[arg(long)]
    scan: bool,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
    /// Exit with code 1 when a fix-now finding is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    fail_on: Option<Level>,
    /// Pause between connections, in milliseconds.
    #[arg(long, default_value_t = 50)]
    pause_ms: u64,
}

#[derive(clap::Args, Debug)]
struct DiscoverArgs {
    /// Domain name, e.g. example.com
    domain: String,
    /// Skip Certificate Transparency (crt.sh).
    #[arg(long)]
    no_ct: bool,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args, Debug)]
struct ScanArgs {
    /// Host name or IP address, with an optional port: example.com, example.com:8443, [2001:db8::1]:443
    target: String,
    /// Run a plaintext opening before TLS. The port defaults to the protocol's usual one.
    #[arg(long, value_enum)]
    starttls: Option<Proto>,
    /// Also check SSH on this port.
    #[arg(long, num_args = 0..=1, default_missing_value = "22", value_name = "PORT")]
    ssh: Option<u16>,
    /// Skip the TLS scan (with --ssh).
    #[arg(long)]
    no_tls: bool,
    /// Print the full result as JSON.
    #[arg(long)]
    json: bool,
    /// Write a CycloneDX CBOM to this file (1.6, or see --cbom-spec). Use - for standard output.
    #[arg(long, value_name = "FILE")]
    cbom: Option<std::path::PathBuf>,
    /// Exit with code 1 when a fix-now finding is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    fail_on: Option<Level>,
    /// Allow private addresses in this range, e.g. 10.0.0.0/8. Repeat for more.
    #[arg(long = "allow-range", value_name = "CIDR")]
    allow_ranges: Vec<String>,
    /// Pause between connections, in milliseconds.
    #[arg(long, default_value_t = 50)]
    pause_ms: u64,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Proto {
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Ldap,
    Postgres,
    Mysql,
    Rdp,
}

impl From<Proto> for Starttls {
    fn from(p: Proto) -> Self {
        match p {
            Proto::Smtp => Self::Smtp,
            Proto::Imap => Self::Imap,
            Proto::Pop3 => Self::Pop3,
            Proto::Ftp => Self::Ftp,
            Proto::Ldap => Self::Ldap,
            Proto::Postgres => Self::Postgres,
            Proto::Mysql => Self::Mysql,
            Proto::Rdp => Self::Rdp,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Level {
    Low,
    Medium,
    High,
    Critical,
}

impl From<Level> for Severity {
    fn from(l: Level) -> Self {
        match l {
            Level::Low => Self::Low,
            Level::Medium => Self::Medium,
            Level::High => Self::High,
            Level::Critical => Self::Critical,
        }
    }
}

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
    findings: &'a [Finding],
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let _ = CBOM_1_7.set(cli.cbom_spec == "1.7");
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Could not start: {e}");
            return ExitCode::from(2);
        }
    };
    match cli.command {
        Command::Scan(args) => rt.block_on(scan(args)),
        Command::Discover(args) => rt.block_on(discover(args)),
        Command::Mail(args) => rt.block_on(mail(args)),
        Command::Dnssec(args) => rt.block_on(dnssec(args)),
        Command::Oidc(args) => rt.block_on(oidc(args)),
        Command::Saml(args) => rt.block_on(saml(args)),
        Command::Ike(args) => rt.block_on(ike(args)),
        Command::Code(args) => code(&args),
        Command::Capabilities(args) => capabilities(&args),
    }
}

fn capabilities(args: &CapabilitiesArgs) -> ExitCode {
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

fn code(args: &CodeArgs) -> ExitCode {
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
    if let Some(path) = args.cbom.as_deref() {
        let doc = clarypt_code::cbom(
            &scan,
            &uuid::Uuid::new_v4().to_string(),
            &clarypt_net::cbom::rfc3339(unix_now()),
        );
        if let Err(e) = write_json(path, &doc) {
            eprintln!("Could not write the CBOM to {}: {e}", path.display());
            return ExitCode::from(2);
        }
    }
    if args.json {
        if !print_json(&scan) {
            return ExitCode::from(2);
        }
    } else {
        print_code(&scan);
    }
    let replace = scan.uses.iter().any(|u| u.level == 0)
        || !scan.keys.is_empty()
        || scan.dependencies.iter().any(|d| {
            matches!(
                d.state,
                clarypt_code::PqState::Replace | clarypt_code::PqState::Upgrade
            )
        });
    if args.fail && replace {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn print_code(scan: &clarypt_code::CodeScan) {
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

#[derive(Serialize)]
struct MailOutput<'a> {
    posture: &'a clarypt_net::mail::MailPosture,
    /// TLS on port 25, per MX host, when scanned.
    tls: &'a [TlsReport],
    findings: &'a [Finding],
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

#[derive(Serialize)]
struct DnssecOutput<'a> {
    #[serde(flatten)]
    posture: &'a clarypt_net::dnssec::DnssecPosture,
    findings: &'a [Finding],
}

async fn dnssec(args: DomainArgs) -> ExitCode {
    let p = clarypt_net::dnssec::dnssec_posture(&args.domain).await;
    let mut findings = clarypt_net::dnssec_findings(&p);
    sort(&mut findings);
    let assessed = p.assessed();
    if !write_cbom(args.cbom.as_deref(), assessed, |b| b.dnssec(&p)) {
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

fn print_dnssec(p: &clarypt_net::dnssec::DnssecPosture) {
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

#[derive(Serialize)]
struct OidcOutput<'a> {
    #[serde(flatten)]
    posture: &'a clarypt_net::oidc::OidcPosture,
    findings: &'a [Finding],
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

async fn oidc(args: OidcArgs) -> ExitCode {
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
    if !write_cbom(args.cbom.as_deref(), assessed, |b| b.oidc(&p)) {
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

fn print_oidc(p: &clarypt_net::oidc::OidcPosture) {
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

#[derive(Serialize)]
struct SamlOutput<'a> {
    #[serde(flatten)]
    posture: &'a clarypt_net::saml::SamlPosture,
    findings: &'a [Finding],
}

async fn saml(args: SamlArgs) -> ExitCode {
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
    if !write_cbom(args.cbom.as_deref(), assessed, |b| {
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

#[derive(Serialize)]
struct IkeOutput<'a> {
    #[serde(flatten)]
    report: &'a clarypt_net::IkeReport,
    findings: &'a [Finding],
}

async fn ike(args: IkeArgs) -> ExitCode {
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
    if !write_cbom(args.cbom.as_deref(), assessed, |b| b.ike(&r)) {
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

fn print_ike(r: &clarypt_net::IkeReport) {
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

fn print_saml(p: &clarypt_net::saml::SamlPosture) {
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

async fn mail(args: MailArgs) -> ExitCode {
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
        match serde_json::to_string_pretty(&out) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("Could not write JSON: {e}");
                return ExitCode::from(2);
            }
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

fn print_mail(p: &clarypt_net::mail::MailPosture) {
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

async fn discover(args: DiscoverArgs) -> ExitCode {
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
        return match serde_json::to_string_pretty(&d) {
            Ok(s) => {
                println!("{s}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Could not write JSON: {e}");
                ExitCode::from(2)
            }
        };
    }
    print_discovery(&d);
    ExitCode::SUCCESS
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

fn print_discovery(d: &clarypt_net::discover::Discovery) {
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

/// Split `host`, `host:port` or `[v6]:port`.
fn split_target(t: &str) -> Option<(String, Option<u16>)> {
    if let Some(rest) = t.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse().ok()?),
            None if after.is_empty() => None,
            None => return None,
        };
        return Some((host.to_owned(), port));
    }
    match t.rsplit_once(':') {
        // A bare IPv6 address has several colons and no port.
        Some((h, _)) if h.contains(':') => Some((t.to_owned(), None)),
        Some((h, p)) => Some((h.to_owned(), Some(p.parse().ok()?))),
        None => Some((t.to_owned(), None)),
    }
    .filter(|(h, _)| !h.is_empty())
}

async fn scan(args: ScanArgs) -> ExitCode {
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
    sort(&mut findings);

    if !write_cbom(args.cbom.as_deref(), assessed, |b| {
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
            findings: &findings,
        };
        match serde_json::to_string_pretty(&out) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("Could not write JSON: {e}");
                return ExitCode::from(2);
            }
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
        if let Some(e) = &ssh_error {
            println!("SSH: {e}");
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

/// HSTS is read only for a plain HTTPS scan on port 443.
fn opts_https(args: &ScanArgs, port: Option<u16>) -> bool {
    !args.no_tls && args.starttls.is_none() && port.unwrap_or(443) == 443
}

fn print_hsts(h: &HstsCheck) {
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

/// Writes the CBOM when `--cbom` was given. False when it could not be written.
/// Nothing is written when nothing was assessed: an empty CBOM would read as
/// "no cryptography found".
fn write_cbom(path: Option<&std::path::Path>, assessed: bool, bom: impl FnOnce(&mut Bom)) -> bool {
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
    if let Err(e) = write_json(path, &v) {
        eprintln!("Could not write the CBOM to {}: {e}", path.display());
        return false;
    }
    true
}

/// Writes a CBOM, as CycloneDX 1.7 when --cbom-spec 1.7 was given.
fn write_json(path: &std::path::Path, bom: &serde_json::Value) -> std::io::Result<()> {
    let text = if CBOM_1_7.get().copied().unwrap_or(false) {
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

fn version_name(v: TlsVersion) -> &'static str {
    match v {
        TlsVersion::Ssl3 => "SSL 3.0",
        TlsVersion::Tls10 => "TLS 1.0",
        TlsVersion::Tls11 => "TLS 1.1",
        TlsVersion::Tls12 => "TLS 1.2",
        TlsVersion::Tls13 => "TLS 1.3",
    }
}

fn print_tls(r: &TlsReport) {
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
    for e in &r.errors {
        println!("  Partly assessed: {e}");
    }
    println!();
}

fn print_ssh(s: &SshServer, kex: &[KexEvidence]) {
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

fn print_findings(findings: &[Finding]) {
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
fn date(secs: i64) -> String {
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
    fn targets() {
        assert_eq!(split_target("example.com"), Some(("example.com".into(), None)));
        assert_eq!(
            split_target("example.com:8443"),
            Some(("example.com".into(), Some(8443)))
        );
        assert_eq!(
            split_target("[2001:db8::1]:443"),
            Some(("2001:db8::1".into(), Some(443)))
        );
        assert_eq!(split_target("2001:db8::1"), Some(("2001:db8::1".into(), None)));
        assert_eq!(split_target("example.com:http"), None);
        assert_eq!(split_target(":443"), None);
    }

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(1_798_675_200), "2026-12-31");
        assert_eq!(date(951_782_400), "2000-02-29");
    }
}
