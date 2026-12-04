//! One TLS leg, end to end: versions, suites, groups with completed-handshake
//! confirmation, and every certificate seen. The result keeps evidence states
//! and errors so a missing answer is never read as a pass.

use std::net::SocketAddr;
use std::time::Duration;

use qshift_core::tls::GROUPS;
use qshift_core::{EvidenceState, TlsVersion};
use qshift_egress::Policy;
use qshift_tls::{
    CertSummary, GroupOutcome, Limits, Starttls, SuiteScan, Target, VersionResult, VersionSupport,
    confirm_group, confirmable, enumerate_suites, probe_groups, probe_versions, summarise,
};
use serde::Serialize;

#[derive(Debug, Clone)]
pub struct TlsOptions {
    pub port: u16,
    pub starttls: Option<Starttls>,
    /// SNI. Defaults to the host when it is a DNS name.
    pub server_name: Option<String>,
    pub limits: Limits,
    pub pause: Duration,
}

impl TlsOptions {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            starttls: None,
            server_name: None,
            limits: Limits::default(),
            pause: Duration::from_millis(50),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupEvidence {
    pub group: u16,
    pub name: &'static str,
    /// `None`: the server did not select it.
    pub state: Option<EvidenceState>,
    /// Why a selected group is not `Completed`.
    pub note: Option<String>,
    pub signature_verified: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertEvidence {
    /// 0 is the leaf.
    pub position: usize,
    pub cert: CertSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsReport {
    pub host: String,
    pub port: u16,
    pub starttls: Option<Starttls>,
    pub server_name: Option<String>,
    pub addr: Option<SocketAddr>,
    pub versions: Vec<VersionResult>,
    pub suites: Vec<SuiteScan>,
    pub groups: Vec<GroupEvidence>,
    pub certificates: Vec<CertEvidence>,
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
    if !qshift_tls::confirmable_openssl(group) {
        ev.note = Some("no second engine for this group yet".to_owned());
        return;
    }
    match qshift_tls::confirm_group_openssl(target, group).await {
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

fn is_dns_name(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_err()
}

pub async fn scan_tls(policy: &Policy, host: &str, opts: &TlsOptions) -> TlsReport {
    let server_name = opts
        .server_name
        .clone()
        .or_else(|| is_dns_name(host).then(|| host.to_owned()));
    let target = Target {
        policy,
        host,
        port: opts.port,
        server_name: server_name.clone(),
        limits: opts.limits,
        pause: opts.pause,
        starttls: opts.starttls,
    };
    let mut report = TlsReport {
        host: host.to_owned(),
        port: opts.port,
        starttls: opts.starttls,
        server_name,
        addr: None,
        versions: Vec::new(),
        suites: Vec::new(),
        groups: Vec::new(),
        certificates: Vec::new(),
        errors: Vec::new(),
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

    for chain in chains {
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
