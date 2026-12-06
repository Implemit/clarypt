//! Probe one host for each key-exchange group and print what it selected.
//! Usage: cargo run -p clarypt-tls --example groups -- example.com [port]

use clarypt_core::NamedGroup;
use clarypt_core::tls::GROUPS;
use clarypt_egress::Policy;
use clarypt_tls::{ClientHelloSpec, Limits, ServerResponse, probe};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let Some(host) = args.next() else {
        eprintln!("usage: groups <host> [port]");
        std::process::exit(2);
    };
    let port = args.next().and_then(|p| p.parse().ok()).unwrap_or(443);
    let policy = Policy::internet();
    for g in GROUPS {
        let spec = ClientHelloSpec::group_probe(g.code, Some(host.clone()));
        let line = match probe(&policy, &host, port, &spec, Limits::default()).await {
            Ok(r) => match r.response {
                ServerResponse::Retry(sh) if sh.key_share_group == Some(g.code) => "selected".to_owned(),
                ServerResponse::Retry(sh) => format!(
                    "asked for {}",
                    sh.key_share_group
                        .and_then(NamedGroup::by_code)
                        .map_or("?", |x| x.name)
                ),
                ServerResponse::Hello { .. } => "hello without retry (unexpected)".to_owned(),
                ServerResponse::Alert(a) => format!("alert {}", a.description),
            },
            Err(e) => format!("error: {e}"),
        };
        println!("{:<26} {line}", g.name);
    }
}
