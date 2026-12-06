//! Enumerate versions, suites, key-exchange parameters and the leaf certificate.
//! Usage: cargo run -p clarypt-tls --example scan -- example.com [port] [smtp|imap|pop3|ftp|ldap|postgres]

use std::time::Duration;

use clarypt_core::{CipherSuite, NamedGroup};
use clarypt_egress::Policy;
use clarypt_tls::{
    GroupOutcome, KeyExchangeParams, Limits, Starttls, Target, VersionSupport, confirm_group, confirmable,
    enumerate_suites, probe_groups, probe_versions, summarise,
};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let Some(host) = args.next() else {
        eprintln!("usage: scan <host> [port]");
        std::process::exit(2);
    };
    let port = args.next().and_then(|p| p.parse().ok()).unwrap_or(443);
    let starttls = match args.next().as_deref() {
        None => None,
        Some("smtp") => Some(Starttls::Smtp),
        Some("imap") => Some(Starttls::Imap),
        Some("pop3") => Some(Starttls::Pop3),
        Some("ftp") => Some(Starttls::Ftp),
        Some("ldap") => Some(Starttls::Ldap),
        Some("postgres") => Some(Starttls::Postgres),
        Some("mysql") => Some(Starttls::Mysql),
        Some("rdp") => Some(Starttls::Rdp),
        Some(other) => {
            eprintln!("unknown STARTTLS protocol {other}");
            std::process::exit(2);
        }
    };
    let policy = Policy::internet();
    let target = Target {
        policy: &policy,
        host: &host,
        port,
        server_name: Some(host.clone()),
        limits: Limits::default(),
        pause: Duration::from_millis(50),
        starttls,
    };
    let versions = match probe_versions(&target).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let tls13 = versions
        .iter()
        .any(|v| v.version == clarypt_core::TlsVersion::Tls13 && v.support == VersionSupport::Supported);
    let mut leaves: Vec<Vec<u8>> = Vec::new();
    for v in versions {
        let VersionSupport::Supported = v.support else {
            println!("{:?}: {:?}", v.version, v.support);
            continue;
        };
        match enumerate_suites(&target, v.version).await {
            Ok(scan) => {
                println!(
                    "{:?}: {} suites, {:?} order",
                    v.version,
                    scan.accepted.len(),
                    scan.preference
                );
                for a in &scan.accepted {
                    let s = CipherSuite::by_code(a.code);
                    let name = s.map_or("unknown", |s| s.name);
                    let status = s.map(CipherSuite::weakest);
                    let kx = match &a.key_exchange {
                        Some(k) => match &k.params {
                            KeyExchangeParams::Ecdhe { group, .. } => group
                                .and_then(NamedGroup::by_code)
                                .map_or("explicit curve".to_owned(), |g| g.name.to_owned()),
                            KeyExchangeParams::Dhe { prime_bits, .. } => format!("DH {prime_bits}"),
                            KeyExchangeParams::RsaExport { modulus_bits } => format!("RSA {modulus_bits}"),
                        },
                        None => a.key_exchange_error.clone().unwrap_or_default(),
                    };
                    println!("  {name:<48} {status:?} {kx}");
                }
                for chain in &scan.chains {
                    if let Some(l) = chain.first()
                        && !leaves.contains(l)
                    {
                        leaves.push(l.clone());
                    }
                }
            }
            Err(e) => println!("{:?}: error {e}", v.version),
        }
    }
    if tls13 {
        match probe_groups(&target).await {
            Ok(groups) => {
                for g in groups {
                    let name = NamedGroup::by_code(g.group).map_or("?", |n| n.name);
                    let state = match g.outcome {
                        GroupOutcome::Selected if confirmable(g.group) => {
                            match confirm_group(&target, g.group).await {
                                Ok(c) if c.group == Some(g.group) => format!(
                                    "completed (suite {:#06x}, signature verified {:?})",
                                    c.cipher_suite.unwrap_or(0),
                                    c.signature_verified
                                ),
                                Ok(c) => format!("completed with another group {:?}", c.group),
                                Err(e) => format!("selected, handshake failed: {e}"),
                            }
                        }
                        GroupOutcome::Selected => "selected, not confirmed".to_owned(),
                        GroupOutcome::Refused(_) => "not selected".to_owned(),
                        other => format!("{other:?}"),
                    };
                    println!("  group {name:<26} {state}");
                }
            }
            Err(e) => println!("groups: error {e}"),
        }
    }
    for der in leaves {
        match summarise(&der) {
            Ok(c) => println!(
                "leaf: {} | key {} {:?} | sig {} {:?} | SCTs {} | SANs {}",
                c.subject,
                c.key.algorithm,
                c.key.status,
                c.signature.algorithm,
                c.signature.status,
                c.sct_count,
                c.dns_names.len()
            ),
            Err(e) => println!("leaf: {e}"),
        }
    }
}
