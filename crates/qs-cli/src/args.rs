use clap::{Parser, Subcommand, ValueEnum};
use clarypt_core::Severity;
use clarypt_tls::Starttls;

#[derive(Parser, Debug)]
#[command(
    name = "clarypt",
    version,
    about = "Check servers for weak and quantum-vulnerable cryptography"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
    /// CycloneDX version of --cbom files: 1.6 or 1.7.
    #[arg(long, global = true, value_name = "VERSION", default_value = "1.6",
          value_parser = clap::builder::PossibleValuesParser::new(clarypt_core::cyclonedx::SPEC_VERSIONS))]
    pub(crate) cbom_spec: String,
}

#[derive(Subcommand, Debug)]
pub(crate) enum Command {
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
    /// JavaScript, TypeScript, C, C++, Rust, Ruby and PHP, and cryptography
    /// libraries in lock files and manifests. Files are read, never built or run.
    Code(CodeArgs),
    /// Scan compiled binaries (ELF, PE, Mach-O) or container tar archives for
    /// cryptographic libraries and embedded keys.
    Binary(BinaryArgs),
    /// List which TLS groups and SSH key exchange methods this scanner can
    /// confirm, and what it does not assess.
    Capabilities(CapabilitiesArgs),
    /// Make or show the key that signs offline bundles.
    OfflineKey(OfflineKeyArgs),
}

#[derive(clap::Args, Debug)]
pub(crate) struct OfflineKeyArgs {
    #[command(subcommand)]
    pub(crate) command: OfflineKeyCommand,
}

#[derive(Subcommand, Debug)]
pub(crate) enum OfflineKeyCommand {
    /// Make a new Ed25519 key pair. The private key file is readable by you
    /// only; the public key is written next to it with a .pub ending.
    New {
        /// Where to write the private key. An existing file is never replaced.
        #[arg(long, value_name = "FILE")]
        out: std::path::PathBuf,
    },
    /// Print the public key and key id of a private key file.
    Show {
        /// Private key file from `clarypt offline-key new`.
        key: std::path::PathBuf,
    },
}

#[derive(clap::Args, Debug)]
pub(crate) struct CapabilitiesArgs {
    /// Print the result as JSON.
    #[arg(long, conflicts_with = "markdown")]
    pub(crate) json: bool,
    /// Print the Markdown page kept in docs/scanner-capabilities.md.
    #[arg(long)]
    pub(crate) markdown: bool,
}

#[derive(clap::Args, Debug)]
pub(crate) struct CodeArgs {
    /// Folders to read. Files in .gitignore, hidden folders and dependency folders are skipped.
    #[arg(required = true)]
    pub(crate) folders: Vec<std::path::PathBuf>,
    /// Print the result as JSON.
    #[arg(long)]
    pub(crate) json: bool,
    /// Write a CycloneDX CBOM to this file (1.6, or see --cbom-spec). Use - for standard output.
    #[arg(long, value_name = "FILE")]
    pub(crate) cbom: Option<std::path::PathBuf>,
    /// Write SARIF 2.1.0 results to this file. Use - for standard output.
    #[arg(long, value_name = "FILE")]
    pub(crate) sarif: Option<std::path::PathBuf>,
    /// Write a signed offline bundle for air-gapped server import. Needs --offline-key.
    #[arg(long, value_name = "FILE", requires = "offline_key")]
    pub(crate) offline_bundle: Option<std::path::PathBuf>,
    /// Private key file from `clarypt offline-key new` that signs the offline bundle.
    #[arg(long, value_name = "FILE", requires = "offline_bundle")]
    pub(crate) offline_key: Option<std::path::PathBuf>,
    /// Evaluate a custom policy JSON file and fail on violations.
    #[arg(long, value_name = "FILE")]
    pub(crate) policy: Option<std::path::PathBuf>,
    /// Exit 1 when the code uses an algorithm to replace, holds a private key,
    /// or depends on a library version without post-quantum algorithms.
    #[arg(long)]
    pub(crate) fail: bool,
    /// Exit with code 1 when any code finding or policy violation is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    pub(crate) fail_on: Option<Level>,
}

#[derive(clap::Args, Debug)]
pub(crate) struct IkeArgs {
    /// Host name or IP address, with an optional port (default 500): vpn.example.com, vpn.example.com:4500
    pub(crate) target: String,
    /// Print the result as JSON.
    #[arg(long)]
    pub(crate) json: bool,
    /// Write a CycloneDX CBOM to this file (1.6, or see --cbom-spec). Use - for standard output.
    #[arg(long, value_name = "FILE")]
    pub(crate) cbom: Option<std::path::PathBuf>,
    /// Exit with code 1 when a fix-now finding is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    pub(crate) fail_on: Option<Level>,
    /// Pause between probes, in milliseconds.
    #[arg(long, default_value_t = 50)]
    pub(crate) pause_ms: u64,
}

#[derive(clap::Args, Debug)]
pub(crate) struct SamlArgs {
    /// Metadata URL, e.g. https://idp.example.com/metadata
    pub(crate) url: String,
    /// Print the result as JSON.
    #[arg(long)]
    pub(crate) json: bool,
    /// Write a CycloneDX CBOM to this file (1.6, or see --cbom-spec). Use - for standard output.
    #[arg(long, value_name = "FILE")]
    pub(crate) cbom: Option<std::path::PathBuf>,
    /// Exit with code 1 when a fix-now finding is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    pub(crate) fail_on: Option<Level>,
}

#[derive(clap::Args, Debug)]
pub(crate) struct OidcArgs {
    /// Issuer URL, e.g. https://accounts.google.com
    #[arg(required_unless_present = "jwks")]
    pub(crate) issuer: Option<String>,
    /// Read this JWKS URL instead of the one discovery names.
    #[arg(long, value_name = "URL")]
    pub(crate) jwks: Option<String>,
    /// Print the result as JSON.
    #[arg(long)]
    pub(crate) json: bool,
    /// Write a CycloneDX CBOM to this file (1.6, or see --cbom-spec). Use - for standard output.
    #[arg(long, value_name = "FILE")]
    pub(crate) cbom: Option<std::path::PathBuf>,
    /// Exit with code 1 when a fix-now finding is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    pub(crate) fail_on: Option<Level>,
}

#[derive(clap::Args, Debug)]
pub(crate) struct DomainArgs {
    /// Domain name, e.g. example.com
    pub(crate) domain: String,
    /// Print the result as JSON.
    #[arg(long)]
    pub(crate) json: bool,
    /// Write a CycloneDX CBOM to this file (1.6, or see --cbom-spec). Use - for standard output.
    #[arg(long, value_name = "FILE")]
    pub(crate) cbom: Option<std::path::PathBuf>,
    /// Exit with code 1 when a fix-now finding is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    pub(crate) fail_on: Option<Level>,
}

#[derive(clap::Args, Debug)]
pub(crate) struct MailArgs {
    /// Domain name, e.g. example.com
    pub(crate) domain: String,
    /// Also scan each MX host's TLS on port 25 and match its certificates to DANE records.
    #[arg(long)]
    pub(crate) scan: bool,
    /// Print the result as JSON.
    #[arg(long)]
    pub(crate) json: bool,
    /// Exit with code 1 when a fix-now finding is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    pub(crate) fail_on: Option<Level>,
    /// Pause between connections, in milliseconds.
    #[arg(long, default_value_t = 50)]
    pub(crate) pause_ms: u64,
}

#[derive(clap::Args, Debug)]
pub(crate) struct DiscoverArgs {
    /// Domain name, e.g. example.com
    pub(crate) domain: String,
    /// Skip Certificate Transparency (crt.sh).
    #[arg(long)]
    pub(crate) no_ct: bool,
    /// Print the result as JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(clap::Args, Debug)]
pub(crate) struct ScanArgs {
    /// Host name or IP address, with an optional port: example.com, example.com:8443, [2001:db8::1]:443
    pub(crate) target: String,
    /// Run a plaintext opening before TLS. The port defaults to the protocol's usual one.
    #[arg(long, value_enum)]
    pub(crate) starttls: Option<Proto>,
    /// Also check SSH on this port.
    #[arg(long, num_args = 0..=1, default_missing_value = "22", value_name = "PORT")]
    pub(crate) ssh: Option<u16>,
    /// Skip the TLS scan (with --ssh).
    #[arg(long)]
    pub(crate) no_tls: bool,
    /// Also ask the UDP port which QUIC versions it offers (version negotiation only).
    #[arg(long)]
    pub(crate) quic: bool,
    /// Print the full result as JSON.
    #[arg(long)]
    pub(crate) json: bool,
    /// Write a CycloneDX CBOM to this file (1.6, or see --cbom-spec). Use - for standard output.
    #[arg(long, value_name = "FILE")]
    pub(crate) cbom: Option<std::path::PathBuf>,
    /// Write SARIF 2.1.0 results to this file. Use - for standard output.
    #[arg(long, value_name = "FILE")]
    pub(crate) sarif: Option<std::path::PathBuf>,
    /// Write a signed offline bundle for air-gapped server import. Needs --offline-key.
    #[arg(long, value_name = "FILE", requires = "offline_key")]
    pub(crate) offline_bundle: Option<std::path::PathBuf>,
    /// Private key file from `clarypt offline-key new` that signs the offline bundle.
    #[arg(long, value_name = "FILE", requires = "offline_bundle")]
    pub(crate) offline_key: Option<std::path::PathBuf>,
    /// Exit with code 1 when a fix-now finding is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    pub(crate) fail_on: Option<Level>,
    /// Allow private addresses in this range, e.g. 10.0.0.0/8. Repeat for more.
    #[arg(long = "allow-range", value_name = "CIDR")]
    pub(crate) allow_ranges: Vec<String>,
    /// Pause between connections, in milliseconds.
    #[arg(long, default_value_t = 50)]
    pub(crate) pause_ms: u64,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum Proto {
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
pub(crate) enum Level {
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

#[derive(clap::Args, Debug)]
pub(crate) struct BinaryArgs {
    /// Files or folders (ELF, PE, Mach-O, or container .tar images) to scan.
    #[arg(required = true)]
    pub(crate) paths: Vec<std::path::PathBuf>,
    /// Print the result as JSON.
    #[arg(long)]
    pub(crate) json: bool,
    /// Write a CycloneDX CBOM to this file (1.6, or see --cbom-spec). Use - for standard output.
    #[arg(long, value_name = "FILE")]
    pub(crate) cbom: Option<std::path::PathBuf>,
    /// Write SARIF 2.1.0 results to this file. Use - for standard output.
    #[arg(long, value_name = "FILE")]
    pub(crate) sarif: Option<std::path::PathBuf>,
    /// Write a signed offline bundle for air-gapped server import. Needs --offline-key.
    #[arg(long, value_name = "FILE", requires = "offline_key")]
    pub(crate) offline_bundle: Option<std::path::PathBuf>,
    /// Private key file from `clarypt offline-key new` that signs the offline bundle.
    #[arg(long, value_name = "FILE", requires = "offline_bundle")]
    pub(crate) offline_key: Option<std::path::PathBuf>,
    /// Exit with code 1 when a finding is at or above this level.
    #[arg(long, value_enum, value_name = "LEVEL")]
    pub(crate) fail_on: Option<Level>,
}

/// Split `host`, `host:port` or `[v6]:port`.
pub(crate) fn split_target(t: &str) -> Option<(String, Option<u16>)> {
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
        assert_eq!(split_target("[::1]extra"), None);
    }

    #[test]
    fn parses_global_cbom_spec_and_subcommands() {
        let cli = Cli::try_parse_from(["clarypt", "--cbom-spec", "1.7", "code", "."])
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(cli.cbom_spec, "1.7");
        assert!(matches!(cli.command, Command::Code(_)));

        assert!(Cli::try_parse_from(["clarypt", "--cbom-spec", "2.0", "capabilities"]).is_err());
        assert!(Cli::try_parse_from(["clarypt", "capabilities", "--json", "--markdown"]).is_err());

        let bin = Cli::try_parse_from(["clarypt", "binary", "/tmp/app", "--json"])
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(bin.command, Command::Binary(_)));

        let q = Cli::try_parse_from(["clarypt", "scan", "example.com", "--quic"])
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(q.command, Command::Scan(s) if s.quic));
        // Client certificate requests are read on every TLS scan, so there is no --mtls flag.
        assert!(Cli::try_parse_from(["clarypt", "scan", "example.com", "--mtls"]).is_err());
    }
}
