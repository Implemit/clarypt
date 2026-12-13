//! Scans of the testbed servers, each with known expected findings.
//!
//! These tests need the testbed and skip without it:
//!
//!   docker compose -f testbed/compose.yml up -d --build --wait
//!   CLARYPT_TESTBED=1 cargo test -p clarypt-net --test testbed

use std::time::Duration;

use clarypt_core::{EvidenceState, FindingClass, TlsVersion};
use clarypt_egress::Policy;
use clarypt_net::mtls::ClientCertState;
use clarypt_net::{
    Finding, IpFamily, TlsOptions, confirm_ssh, ike_findings, probe_ssh, scan_tls, scan_tls_legs,
    ssh_findings, tls_findings,
};
use clarypt_tls::Starttls;

const TLS_MODERN: &str = "172.30.77.10";
const TLS_LEGACY: &str = "172.30.77.11";
const TLS_MTLS: &str = "172.30.77.12";
const SSH_MODERN: &str = "172.30.77.20";
const SSH_LEGACY: &str = "172.30.77.21";
const MYSQL: &str = "172.30.77.30";
const RDP: &str = "172.30.77.31";
const IKE_MODERN: &str = "172.30.77.40";
const IKE_LEGACY: &str = "172.30.77.41";
const SMTP: &str = "172.30.77.50";
const LDAP: &str = "172.30.77.51";
const POSTGRES: &str = "172.30.77.52";

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn enabled() -> bool {
    let on = std::env::var_os("CLARYPT_TESTBED").is_some();
    if !on {
        eprintln!("skipped: set CLARYPT_TESTBED=1 with the testbed running");
    }
    on
}

fn policy() -> Result<Policy, Box<dyn std::error::Error>> {
    Ok(Policy::lan(&["172.30.77.0/24"])?)
}

fn controls(findings: &[Finding]) -> Vec<&'static str> {
    findings.iter().map(|f| f.control).collect()
}

fn fix_now(findings: &[Finding]) -> Vec<&'static str> {
    findings
        .iter()
        .filter(|f| f.class == FindingClass::FixNow)
        .map(|f| f.control)
        .collect()
}

fn opts() -> TlsOptions {
    let mut o = TlsOptions::new(443);
    o.pause = Duration::from_millis(5);
    o
}

#[tokio::test]
async fn tls_modern_completes_hybrid_and_has_nothing_to_fix() -> TestResult {
    if !enabled() {
        return Ok(());
    }
    let r = scan_tls(&policy()?, TLS_MODERN, &opts()).await;
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(r.supports(TlsVersion::Tls13));
    assert!(!r.supports(TlsVersion::Tls12));
    let state = |name: &str| r.groups.iter().find(|g| g.name == name).and_then(|g| g.state);
    assert_eq!(state("X25519MLKEM768"), Some(EvidenceState::Completed));
    // rustls has no SecP384r1MLKEM1024: only the OpenSSL engine completes it.
    let p384 = if cfg!(feature = "openssl") {
        EvidenceState::Completed
    } else {
        EvidenceState::Selected
    };
    assert_eq!(state("SecP384r1MLKEM1024"), Some(p384));
    assert_eq!(state("secp256r1"), None);

    let f = tls_findings(&r);
    let real: Vec<&str> = f
        .iter()
        .filter(|f| f.class == FindingClass::FixNow && f.control != "tls.kex.pq-unconfirmed")
        .map(|f| f.control)
        .collect();
    // The testbed certificate is self-signed, so no public store vouches for it.
    assert_eq!(real, ["tls.cert.untrusted"], "unexpected findings");
    assert!(controls(&f).contains(&"tls.cert.quantum-vulnerable"));
    // No client certificate is asked for, and that is recorded, not skipped.
    assert_eq!(r.client_auth.len(), 1);
    assert_eq!(r.client_auth[0].state, ClientCertState::NotRequested);
    Ok(())
}

#[tokio::test]
async fn tls_mtls_request_is_read_on_tls12_and_tls13() -> TestResult {
    if !enabled() {
        return Ok(());
    }
    let r = scan_tls(&policy()?, TLS_MTLS, &opts()).await;
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(r.supports(TlsVersion::Tls13) && r.supports(TlsVersion::Tls12));
    let leg = |v: &str| {
        r.client_auth
            .iter()
            .find(|m| m.tls_version == v)
            .ok_or_else(|| format!("no {v} result in {:?}", r.client_auth))
    };

    // TLS 1.3: read through the rustls handshake, which sees only schemes TLS 1.3 allows.
    let t13 = leg("TLS 1.3")?;
    assert_eq!(t13.state, ClientCertState::Requested, "{t13:?}");
    assert!(t13.parsed);
    assert_eq!(t13.addr.map(|a| a.ip().to_string()).as_deref(), Some(TLS_MTLS));
    assert!(
        t13.signature_schemes
            .iter()
            .any(|s| s == "ecdsa_secp256r1_sha256"),
        "{t13:?}"
    );
    assert!(!t13.accepts_weak_signature, "{t13:?}");
    assert_eq!(t13.ca_names, ["CN=Testbed-Client-CA"]);

    // TLS 1.2: read whole from the plaintext flight.
    let t12 = leg("TLS 1.2")?;
    assert_eq!(t12.state, ClientCertState::Requested, "{t12:?}");
    assert!(
        t12.signature_schemes.iter().any(|s| s == "rsa_pkcs1_sha1"),
        "{t12:?}"
    );
    assert!(
        t12.signature_schemes
            .iter()
            .any(|s| s == "ecdsa_secp256r1_sha256"),
        "{t12:?}"
    );
    assert!(t12.accepts_weak_signature);
    assert!(!t12.offers_pq_signature);
    assert_eq!(t12.ca_names, ["CN=Testbed-Client-CA"]);

    let f = tls_findings(&r);
    let find = |c: &str| f.iter().find(|x| x.control == c);
    let weak = find("mtls.client.weak-sig-alg").ok_or("no weak client signature finding")?;
    assert_eq!(weak.class, FindingClass::FixNow);
    assert_eq!(weak.items, ["rsa_pkcs1_sha1 (TLS 1.2)"]);
    let no_pq = find("mtls.client.no-pq-sig-alg").ok_or("no post-quantum finding")?;
    assert_eq!(no_pq.class, FindingClass::EcosystemBlocked);
    assert_eq!(no_pq.items.len(), 2, "{:?}", no_pq.items);
    assert!(find("mtls.client.unconstrained-ca-list").is_none());
    Ok(())
}

#[tokio::test]
async fn a_pinned_leg_uses_only_its_address() -> TestResult {
    if !enabled() {
        return Ok(());
    }
    // An IP literal is one leg, on its own family.
    let legs = scan_tls_legs(&policy()?, TLS_MODERN, &opts()).await;
    assert_eq!(legs.len(), 1);
    assert_eq!(legs[0].family, Some(IpFamily::Ipv4));
    assert_eq!(
        legs[0].addr.map(|a| a.ip().to_string()).as_deref(),
        Some(TLS_MODERN)
    );

    // Pinned to the legacy server, a scan of a name reaches only that server and
    // keeps the name for SNI and the report.
    let mut o = opts();
    o.address = Some(TLS_LEGACY.parse()?);
    let r = scan_tls(&policy()?, "tls.example.test", &o).await;
    assert_eq!(r.host, "tls.example.test");
    assert_eq!(r.server_name.as_deref(), Some("tls.example.test"));
    assert!(r.supports(TlsVersion::Tls10), "{:?}", r.errors);
    for v in r.versions.iter().filter_map(|v| v.addr) {
        assert_eq!(v.ip().to_string(), TLS_LEGACY);
    }
    Ok(())
}

#[tokio::test]
async fn tls_legacy_shows_every_planted_weakness() -> TestResult {
    if !enabled() {
        return Ok(());
    }
    let r = scan_tls(&policy()?, TLS_LEGACY, &opts()).await;
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(r.supports(TlsVersion::Tls10));
    assert!(!r.supports(TlsVersion::Tls13));
    assert_eq!(r.certificates.len(), 2, "leaf and test CA");

    let f = fix_now(&tls_findings(&r));
    for want in [
        "tls.version.deprecated",
        "tls.kex.no-pq",
        "tls.kex.weak-params",
        "tls.suite.broken",
        "tls.suite.no-forward-secrecy",
        "tls.cert.weak-key",
        "tls.cert.weak-signature",
    ] {
        assert!(f.contains(&want), "missing {want} in {f:?}");
    }
    assert!(!f.contains(&"tls.version.ssl3"));
    Ok(())
}

#[tokio::test]
async fn mysql_upgrades_to_tls_after_the_greeting() -> TestResult {
    if !enabled() {
        return Ok(());
    }
    let mut o = opts();
    o.port = 3306;
    o.starttls = Some(Starttls::Mysql);
    let r = scan_tls(&policy()?, MYSQL, &o).await;
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(r.supports(TlsVersion::Tls13));
    assert!(!r.certificates.is_empty());
    // MySQL sets its own key exchange groups, so no hybrid group is offered
    // even on OpenSSL 3.5. The certificate is the image's own self-signed one.
    // MySQL asks every client for a certificate it does not require, and names no CA.
    assert_eq!(
        fix_now(&tls_findings(&r)),
        [
            "tls.kex.no-pq",
            "tls.cert.untrusted",
            "mtls.client.unconstrained-ca-list"
        ]
    );
    Ok(())
}

#[tokio::test]
async fn rdp_negotiates_then_completes_tls() -> TestResult {
    if !enabled() {
        return Ok(());
    }
    let mut o = opts();
    o.port = 3389;
    o.starttls = Some(Starttls::Rdp);
    let r = scan_tls(&policy()?, RDP, &o).await;
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(!r.certificates.is_empty());
    assert!(r.supports(TlsVersion::Tls13) && r.supports(TlsVersion::Tls12));
    assert!(!r.supports(TlsVersion::Tls11));
    // xrdp's default cipher list ("HIGH") keeps static RSA suites on TLS 1.2.
    assert_eq!(
        fix_now(&tls_findings(&r)),
        ["tls.suite.no-forward-secrecy", "tls.cert.untrusted"]
    );
    Ok(())
}

fn ike_opts() -> clarypt_net::ike::IkeOptions {
    clarypt_net::ike::IkeOptions {
        pause: Duration::from_millis(5),
        ..Default::default()
    }
}

fn accepted(r: &clarypt_net::ike::IkeReport, kind: clarypt_net::ike::Kind) -> Vec<&'static str> {
    r.accepted(kind).map(|a| a.name).collect()
}

#[tokio::test]
async fn ike_modern_picks_ml_kem() -> TestResult {
    if !enabled() {
        return Ok(());
    }
    use clarypt_net::ike::{Kind, scan_ike};
    let r = scan_ike(&policy()?, IKE_MODERN, &ike_opts()).await;
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let chosen: Vec<&str> = r.chosen.iter().map(|a| a.name).collect();
    assert_eq!(
        chosen,
        ["AES-GCM-256", "HMAC-SHA2-384", "Curve25519", "ML-KEM-768"]
    );
    assert!(r.intermediate);
    assert_eq!(accepted(&r, Kind::Encryption), ["AES-GCM-256"]);
    assert_eq!(accepted(&r, Kind::Prf), ["HMAC-SHA2-384"]);
    assert!(accepted(&r, Kind::Integrity).is_empty());
    assert_eq!(accepted(&r, Kind::KeyExchange), ["ECP-384", "Curve25519"]);
    assert_eq!(accepted(&r, Kind::AdditionalKeyExchange), ["ML-KEM-768"]);
    assert!(ike_findings(&r).is_empty());
    Ok(())
}

#[tokio::test]
async fn ike_legacy_shows_every_planted_weakness() -> TestResult {
    if !enabled() {
        return Ok(());
    }
    use clarypt_net::ike::{Kind, scan_ike};
    let r = scan_ike(&policy()?, IKE_LEGACY, &ike_opts()).await;
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(accepted(&r, Kind::Encryption), ["3DES", "AES-CBC-128"]);
    assert_eq!(
        accepted(&r, Kind::KeyExchange),
        ["MODP-1024", "MODP-1536", "MODP-2048"]
    );
    assert!(accepted(&r, Kind::AdditionalKeyExchange).is_empty());
    assert_eq!(
        controls(&ike_findings(&r)),
        [
            "ike.kex.weak-group",
            "ike.encr.weak",
            "ike.hash.weak",
            "ike.kex.no-pq"
        ]
    );
    Ok(())
}

/// Real servers behind each plaintext opening, on their packaged defaults.
#[tokio::test]
async fn starttls_servers_on_their_defaults() -> TestResult {
    if !enabled() {
        return Ok(());
    }
    let cases: [(&str, u16, Starttls, TlsVersion, &[&str]); 3] = [
        // Postfix's opportunistic TLS keeps TLS 1.0 and anonymous DH suites,
        // which OpenSSL pairs with a 1024-bit group.
        (
            SMTP,
            25,
            Starttls::Smtp,
            TlsVersion::Tls10,
            &[
                "tls.version.deprecated",
                "tls.suite.broken",
                "tls.suite.no-forward-secrecy",
                "tls.kex.weak-params",
                "tls.cert.untrusted",
            ],
        ),
        // OpenLDAP takes OpenSSL 3.5's groups, so the hybrid group is offered.
        (
            LDAP,
            389,
            Starttls::Ldap,
            TlsVersion::Tls12,
            &["tls.suite.no-forward-secrecy", "tls.cert.untrusted"],
        ),
        // PostgreSQL 18 sets ssl_groups to X25519 and P-256.
        (
            POSTGRES,
            5432,
            Starttls::Postgres,
            TlsVersion::Tls12,
            &[
                "tls.kex.no-pq",
                "tls.suite.no-forward-secrecy",
                "tls.cert.untrusted",
            ],
        ),
    ];
    for (host, port, proto, lowest, want) in cases {
        let mut o = opts();
        o.port = port;
        o.starttls = Some(proto);
        let r = scan_tls(&policy()?, host, &o).await;
        assert!(r.errors.is_empty(), "{proto:?}: {:?}", r.errors);
        assert!(r.supports(TlsVersion::Tls13) && r.supports(lowest), "{proto:?}");
        assert_eq!(r.certificates.len(), 1, "{proto:?}");
        assert_eq!(fix_now(&tls_findings(&r)), want, "{proto:?}");
    }
    Ok(())
}

#[tokio::test]
async fn ssh_modern_completes_mlkem() -> TestResult {
    if !enabled() {
        return Ok(());
    }
    let p = policy()?;
    let s = probe_ssh(
        &p,
        SSH_MODERN,
        22,
        Duration::from_secs(5),
        Duration::from_secs(10),
    )
    .await?;
    assert!(s.ident.software.starts_with("OpenSSH_10"));
    assert!(s.kexinit.strict_kex());
    let kex = confirm_ssh(
        &p,
        &s,
        Duration::from_secs(5),
        Duration::from_secs(10),
        Duration::from_millis(5),
    )
    .await;
    let mlkem = kex.iter().find(|e| e.name == "mlkem768x25519-sha256");
    assert_eq!(mlkem.map(|e| e.state), Some(EvidenceState::Completed));
    // russh has no sntrup, so it stays advertised only.
    assert!(
        kex.iter()
            .filter(|e| e.name.starts_with("sntrup"))
            .all(|e| e.state == EvidenceState::Offered && e.note.is_some())
    );

    let f = fix_now(&ssh_findings(&s, &kex));
    assert!(f.is_empty(), "unexpected findings: {f:?}");
    Ok(())
}

#[tokio::test]
async fn ssh_legacy_completes_sha1_key_exchange() -> TestResult {
    if !enabled() {
        return Ok(());
    }
    let p = policy()?;
    let s = probe_ssh(
        &p,
        SSH_LEGACY,
        22,
        Duration::from_secs(5),
        Duration::from_secs(10),
    )
    .await?;
    let kex = confirm_ssh(
        &p,
        &s,
        Duration::from_secs(5),
        Duration::from_secs(10),
        Duration::from_millis(5),
    )
    .await;
    let findings = ssh_findings(&s, &kex);
    let f = fix_now(&findings);
    for want in ["ssh.kex.no-pq", "ssh.kex.broken", "ssh.hostkey.broken"] {
        assert!(f.contains(&want), "missing {want} in {f:?}");
    }
    let broken = findings.iter().find(|f| f.control == "ssh.kex.broken");
    assert_eq!(broken.map(|f| f.evidence), Some(EvidenceState::Completed));
    Ok(())
}

#[tokio::test]
async fn loopback_stays_refused_even_with_a_lan_policy() -> TestResult {
    // Runs without the testbed: the egress guard must refuse before connecting.
    let r = scan_tls(&policy()?, "127.0.0.1", &opts()).await;
    assert!(!r.reachable());
    assert!(r.errors.iter().any(|e| e.contains("loopback")), "{:?}", r.errors);
    Ok(())
}

/// What an agent sends is read back by the server, which applies its own rules:
/// the findings must not change on the way.
#[tokio::test]
async fn reports_survive_the_trip_from_an_agent() -> TestResult {
    use clarypt_net::probe::{Probe, Report, run};
    use clarypt_net::sweep::Scope;
    if !enabled() {
        return Ok(());
    }
    let scope = Scope::parse(&["172.30.77.0/24"], &[443, 22, 500])?;
    let policy = scope.policy()?;
    for (host, port) in [
        (TLS_LEGACY, 443),
        (TLS_MODERN, 443),
        (SSH_LEGACY, 22),
        (IKE_LEGACY, 500),
    ] {
        let probe = Probe::for_port(port);
        let report = run(&policy, host, port, probe).await;
        let sent = serde_json::to_vec(&report)?;
        let back: Report = serde_json::from_slice(&sent)?;
        assert!(back.is_from(probe), "{host}");
        let (a, b) = (report.findings(), back.findings());
        assert!(!a.is_empty() || host == TLS_MODERN, "{host} found nothing");
        assert_eq!(controls(&a), controls(&b), "{host}");
        assert_eq!(
            a.iter().map(|f| &f.items).collect::<Vec<_>>(),
            b.iter().map(|f| &f.items).collect::<Vec<_>>(),
            "{host}"
        );
    }
    // The internet stays out of reach of an agent's sweep.
    assert!(!clarypt_net::sweep::answers(&policy, "1.1.1.1", 443).await);
    Ok(())
}
