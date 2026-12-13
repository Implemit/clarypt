//! One TLS leg, end to end: versions, suites, groups with completed-handshake
//! confirmation, and every certificate seen. The result keeps evidence states
//! and errors so a missing answer is never read as a pass.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use clarypt_core::tls::GROUPS;
use clarypt_core::{EvidenceState, TlsVersion};
use clarypt_egress::Policy;
use clarypt_tls::trust::TrustResult;
use clarypt_tls::{
    CertSummary, GroupOutcome, Limits, Starttls, SuiteScan, Target, VersionResult, VersionSupport,
    confirm_group, confirmable, enumerate_suites, probe_groups, probe_versions, summarise,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct TlsOptions {
    pub port: u16,
    pub starttls: Option<Starttls>,
    /// SNI. Defaults to the host when it is a DNS name.
    pub server_name: Option<String>,
    pub limits: Limits,
    pub pause: Duration,
    /// Connect only to this address. `scan_tls_legs` sets one per address family.
    pub address: Option<IpAddr>,
}

impl TlsOptions {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            starttls: None,
            server_name: None,
            limits: Limits::default(),
            pause: Duration::from_millis(50),
            address: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupEvidence {
    pub group: u16,
    #[serde(deserialize_with = "clarypt_core::tls::group_name")]
    pub name: clarypt_core::TableName,
    /// `None`: the server did not select it.
    pub state: Option<EvidenceState>,
    /// Why a selected group is not `Completed`.
    pub note: Option<String>,
    pub signature_verified: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertEvidence {
    /// 0 is the leaf.
    pub position: usize,
    pub cert: CertSummary,
}

/// One certificate chain as a server sent it, and what the trust store says of it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainEvidence {
    /// SHA-256 of each certificate, leaf first, in the order sent.
    pub certificates: Vec<String>,
    pub trust: TrustResult,
    /// The certificates as sent, for checks such as DANE.
    #[serde(skip)]
    pub der: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsReport {
    pub host: String,
    pub port: u16,
    pub starttls: Option<Starttls>,
    pub server_name: Option<String>,
    pub addr: Option<SocketAddr>,
    /// `ipv4` or `ipv6` when the leg was pinned to one address family.
    pub family: Option<IpFamily>,
    /// The scanner has no route to this family, so the leg was not assessed.
    /// This says nothing about the host.
    pub no_route: bool,
    pub versions: Vec<VersionResult>,
    pub suites: Vec<SuiteScan>,
    pub groups: Vec<GroupEvidence>,
    pub certificates: Vec<CertEvidence>,
    /// Each distinct chain seen, with its trust result.
    pub chains: Vec<ChainEvidence>,
    /// Whether the server asked for a client certificate (mutual TLS), one report per
    /// TLS version tested: TLS 1.3 through one rustls handshake, TLS 1.2 and earlier
    /// from the plaintext flight the suite enumeration already read.
    #[serde(default)]
    pub client_auth: Vec<crate::mtls::MtlsReport>,
    /// Set when the leg could not be assessed in full.
    pub errors: Vec<String>,
}

impl TlsReport {
    pub fn supports(&self, v: TlsVersion) -> bool {
        self.versions
            .iter()
            .any(|r| r.version == v && r.support == VersionSupport::Supported)
    }

    /// Whether any TLS version answered. `false` means the leg was not assessed.
    pub fn reachable(&self) -> bool {
        self.versions
            .iter()
            .any(|r| r.support == VersionSupport::Supported)
    }
}

/// Groups rustls cannot complete go to OpenSSL when the `openssl` feature is on.
#[cfg(feature = "openssl")]
async fn confirm_second_engine(
    target: &Target<'_>,
    group: u16,
    ev: &mut GroupEvidence,
    chains: &mut Vec<Vec<Vec<u8>>>,
) {
    if !clarypt_tls::confirmable_openssl(group) {
        ev.note = Some("no second engine for this group yet".to_owned());
        return;
    }
    match clarypt_tls::confirm_group_openssl(target, group).await {
        Ok(c) if c.group == Some(group) => {
            ev.state = Some(EvidenceState::Completed);
            ev.signature_verified = c.signature_verified;
            chains.push(c.chain);
        }
        Ok(_) => ev.note = Some("OpenSSL handshake did not use TLS 1.3".to_owned()),
        Err(e) => ev.note = Some(format!("OpenSSL handshake failed: {e}")),
    }
}

#[cfg(not(feature = "openssl"))]
async fn confirm_second_engine(
    _target: &Target<'_>,
    _group: u16,
    ev: &mut GroupEvidence,
    _chains: &mut Vec<Vec<Vec<u8>>>,
) {
    ev.note = Some("no second engine for this group in this build".to_owned());
}

/// Client certificate requests: one extra rustls handshake for TLS 1.3, and the
/// flights the suite enumeration kept for each earlier version.
async fn client_auth(target: &Target<'_>, report: &mut TlsReport) {
    use crate::mtls::{ClientCertState, MtlsReport, from_legacy_flight, from_tls13_probe};

    let (host, port) = (report.host.clone(), report.port);
    if report.supports(TlsVersion::Tls13) {
        let r = match clarypt_tls::probe_client_auth_tls13(target).await {
            Ok(p) => from_tls13_probe(&host, port, &p),
            Err(e) => MtlsReport::without_request(
                &host,
                port,
                "TLS 1.3",
                ClientCertState::NotTested,
                &format!("handshake failed before a request could be seen: {e}"),
            ),
        };
        report.client_auth.push(r);
        if !target.pause.is_zero() {
            tokio::time::sleep(target.pause).await;
        }
    }
    for v in [
        TlsVersion::Tls12,
        TlsVersion::Tls11,
        TlsVersion::Tls10,
        TlsVersion::Ssl3,
    ] {
        if !report.supports(v) {
            continue;
        }
        let addr = report
            .versions
            .iter()
            .find(|r| r.version == v)
            .and_then(|r| r.addr);
        let mut r = match report.suites.iter().find(|s| s.version == v) {
            Some(scan) if !scan.accepted.is_empty() => {
                from_legacy_flight(&host, port, v, scan.certificate_request.as_deref())
            }
            _ => MtlsReport::without_request(
                &host,
                port,
                crate::mtls::version_name(v),
                ClientCertState::NotTested,
                "no handshake for this version got far enough",
            ),
        };
        r.addr = addr;
        report.client_auth.push(r);
    }
}

fn is_dns_name(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_err()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpFamily {
    Ipv4,
    Ipv6,
}

impl IpFamily {
    pub const fn of(ip: IpAddr) -> Self {
        if ip.is_ipv4() { Self::Ipv4 } else { Self::Ipv6 }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
        }
    }
}

/// Scan each address family as its own leg: the first IPv4 and the first IPv6
/// address the name resolves to, each pinned for every connection of its leg. An IP
/// literal, or a pinned address in `opts`, is one leg.
pub async fn scan_tls_legs(policy: &Policy, host: &str, opts: &TlsOptions) -> Vec<TlsReport> {
    if opts.address.is_some() || !is_dns_name(host.trim_start_matches('[').trim_end_matches(']')) {
        return vec![scan_tls(policy, host, opts).await];
    }
    let Ok(addrs) = clarypt_egress::resolve_all(policy, host, opts.port).await else {
        // Records the resolution error the usual way.
        return vec![scan_tls(policy, host, opts).await];
    };
    let mut legs = Vec::new();
    for family in [IpFamily::Ipv4, IpFamily::Ipv6] {
        let Some(addr) = addrs.iter().find(|a| IpFamily::of(a.ip()) == family) else {
            continue;
        };
        let mut leg_opts = opts.clone();
        leg_opts.address = Some(addr.ip());
        if clarypt_egress::has_route(addr.ip()) {
            legs.push(scan_tls(policy, host, &leg_opts).await);
        } else {
            let mut r = empty_report(host, &leg_opts);
            r.addr = Some(*addr);
            r.no_route = true;
            r.errors
                .push(format!("No {} route from this scanner", family.label()));
            legs.push(r);
        }
    }
    legs
}

fn empty_report(host: &str, opts: &TlsOptions) -> TlsReport {
    TlsReport {
        host: host.to_owned(),
        port: opts.port,
        starttls: opts.starttls,
        server_name: opts
            .server_name
            .clone()
            .or_else(|| is_dns_name(host).then(|| host.to_owned())),
        addr: None,
        family: opts
            .address
            .or_else(|| host.trim_start_matches('[').trim_end_matches(']').parse().ok())
            .map(IpFamily::of),
        no_route: false,
        versions: Vec::new(),
        suites: Vec::new(),
        groups: Vec::new(),
        certificates: Vec::new(),
        chains: Vec::new(),
        client_auth: Vec::new(),
        errors: Vec::new(),
    }
}

pub async fn scan_tls(policy: &Policy, host: &str, opts: &TlsOptions) -> TlsReport {
    let mut report = empty_report(host, opts);
    let server_name = report.server_name.clone();
    // A pinned leg connects to its address; SNI and names stay those of the host.
    let pinned = opts.address.map(|ip| ip.to_string());
    let target = Target {
        policy,
        host: pinned.as_deref().unwrap_or(host),
        port: opts.port,
        server_name: server_name.clone(),
        limits: opts.limits,
        pause: opts.pause,
        starttls: opts.starttls,
    };

    match probe_versions(&target).await {
        Ok(v) => report.versions = v,
        Err(e) => {
            report.errors.push(format!("versions: {e}"));
            return report;
        }
    }
    report.addr = report.versions.iter().find_map(|v| v.addr);

    let mut chains: Vec<Vec<Vec<u8>>> = Vec::new();
    let supported: Vec<TlsVersion> = report
        .versions
        .iter()
        .filter(|v| v.support == VersionSupport::Supported)
        .map(|v| v.version)
        .collect();
    for v in supported {
        match enumerate_suites(&target, v).await {
            Ok(scan) => {
                chains.extend(scan.chains.iter().cloned());
                report.suites.push(scan);
            }
            Err(e) => report.errors.push(format!("{v:?} suites: {e}")),
        }
    }

    client_auth(&target, &mut report).await;

    if report.supports(TlsVersion::Tls13) {
        match probe_groups(&target).await {
            Ok(results) => {
                for r in results {
                    let name = GROUPS
                        .iter()
                        .find(|g| g.code == r.group)
                        .map_or("unknown", |g| g.name);
                    let mut ev = GroupEvidence {
                        group: r.group,
                        name,
                        state: None,
                        note: None,
                        signature_verified: None,
                    };
                    if r.outcome == GroupOutcome::Selected {
                        ev.state = Some(EvidenceState::Selected);
                        if confirmable(r.group) {
                            match confirm_group(&target, r.group).await {
                                Ok(c) if c.group == Some(r.group) => {
                                    ev.state = Some(EvidenceState::Completed);
                                    ev.signature_verified = c.signature_verified;
                                    chains.push(c.chain);
                                }
                                Ok(c) => {
                                    ev.note = Some(format!("handshake completed with group {:?}", c.group));
                                }
                                Err(e) => ev.note = Some(format!("handshake failed: {e}")),
                            }
                        } else {
                            confirm_second_engine(&target, r.group, &mut ev, &mut chains).await;
                        }
                    }
                    report.groups.push(ev);
                }
            }
            Err(e) => report.errors.push(format!("groups: {e}")),
        }
    }

    let name = report.server_name.clone().unwrap_or_else(|| host.to_owned());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    for chain in chains {
        let hashes: Vec<String> = chain
            .iter()
            .map(|der| clarypt_tls::cert::fingerprint(der))
            .collect();
        if !hashes.is_empty() && !report.chains.iter().any(|c| c.certificates == hashes) {
            report.chains.push(ChainEvidence {
                certificates: hashes,
                trust: clarypt_tls::trust::validate(&chain, &name, now),
                der: chain.clone(),
            });
        }
        for (position, der) in chain.iter().enumerate() {
            match summarise(der) {
                Ok(cert) => {
                    if !report.certificates.iter().any(|c| c.cert.sha256 == cert.sha256) {
                        report.certificates.push(CertEvidence { position, cert });
                    }
                }
                Err(e) => report.errors.push(format!("certificate {position}: {e}")),
            }
        }
    }
    report
}
