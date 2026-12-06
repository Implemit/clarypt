//! Read an SSH server's banner and advertised algorithms.
//! Usage: cargo run -p clarypt-net --example ssh -- example.com [port]

use std::time::Duration;

use clarypt_core::ssh::{KEX_PSEUDO, SshAlgorithm, SshKind};
use clarypt_egress::Policy;
use clarypt_net::{confirm_kex, confirmable_kex, probe_ssh};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let Some(host) = args.next() else {
        eprintln!("usage: ssh <host> [port]");
        std::process::exit(2);
    };
    let port = args.next().and_then(|p| p.parse().ok()).unwrap_or(22);
    let policy = Policy::internet();
    match probe_ssh(
        &policy,
        &host,
        port,
        Duration::from_secs(5),
        Duration::from_secs(10),
    )
    .await
    {
        Ok(s) => {
            println!(
                "{} {} {:?} strict-kex={}",
                s.ident.protocol,
                s.ident.software,
                s.ident.comments,
                s.kexinit.strict_kex()
            );
            let show = |label: &str, kind: SshKind, names: &[String]| {
                for n in names.iter().filter(|n| !KEX_PSEUDO.contains(&n.as_str())) {
                    println!("  {label:<8} {n:<44} {:?}", SshAlgorithm::status_of(kind, n));
                }
            };
            show("kex", SshKind::Kex, &s.kexinit.kex);
            show("hostkey", SshKind::HostKey, &s.kexinit.host_key);
            show("cipher", SshKind::Cipher, &s.kexinit.ciphers_s2c);
            show("mac", SshKind::Mac, &s.kexinit.macs_s2c);
            for k in s.kexinit.kex.iter().filter(|k| confirmable_kex(k)) {
                let r = confirm_kex(
                    &policy,
                    &host,
                    port,
                    k,
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                )
                .await;
                match r {
                    Ok(c) => println!(
                        "  confirm  {k:<44} completed, host key {}, {}, strict={}",
                        c.host_key, c.cipher, c.strict_kex
                    ),
                    Err(e) => println!("  confirm  {k:<44} {e}"),
                }
            }
        }
        Err(e) => println!("error: {e}"),
    }
}
