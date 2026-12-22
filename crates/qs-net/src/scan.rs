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
    CertSummary, GroupOutcome, GroupResult, Limits, Refusal, Starttls, SuiteScan, Target, VersionResult,
    VersionSupport, confirm_group, confirmable, enumerate_suites, probe_groups, probe_versions, summarise,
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

/// Only fixed stage names and elapsed times may leave the scanner for logs.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum TlsStage {
    Resolve,
    Versions,
    Suites,
    ClientAuth,
    Groups,
    Certificates,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TimedTls {
    pub stages_ms: Vec<(TlsStage, u64)>,
    pub result: TimedResult,
}

/// Never score an unfinished report. Only keep positive evidence from completed work.
#[derive(Debug, Serialize, Deserialize)]
pub enum TimedResult {
    Finished(Vec<TlsReport>),
    Timeout(Vec<TlsVersion>),
}

struct Progress {
    started: tokio::time::Instant,
    stage: TlsStage,
    timings: Vec<(TlsStage, u64)>,
    confirmed: Vec<TlsVersion>,
    inconclusive_groups: bool,
}

impl Progress {
    fn record(&mut self) {
        let now = tokio::time::Instant::now();
        self.timings
            .push((self.stage, (now - self.started).as_millis() as u64));
        self.started = now;
    }

    fn enter(&mut self, stage: TlsStage) {
        self.record();
        self.stage = stage;
    }
}

async fn with_budget(budget: Duration, scan: impl AsyncFnOnce(&mut Progress) -> Vec<TlsReport>) -> TimedTls {
    let mut progress = Progress {
        started: tokio::time::Instant::now(),
        stage: TlsStage::Resolve,
        timings: Vec::new(),
        confirmed: Vec::new(),
        inconclusive_groups: false,
    };
    let result = tokio::time::timeout(budget, scan(&mut progress)).await;
    progress.record();
    TimedTls {
        stages_ms: progress.timings,
        result: match result {
            Ok(legs) if !progress.inconclusive_groups => TimedResult::Finished(legs),
            _ => {
                progress.confirmed.sort_unstable();
                progress.confirmed.dedup();
                TimedResult::Timeout(progress.confirmed)
            }
        },
    }
}

/// One wall-clock budget covers resolution and both address families.
pub async fn timed_tls(policy: &Policy, host: &str, opts: &TlsOptions, budget: Duration) -> TimedTls {
    with_budget(budget, async |progress| {
        scan_legs(policy, host, opts, Some(progress)).await
    })
    .await
}

/// Scan each address family as its own leg: the first IPv4 and the first IPv6
/// address the name resolves to, each pinned for every connection of its leg. An IP
/// literal, or a pinned address in `opts`, is one leg.
pub async fn scan_tls_legs(policy: &Policy, host: &str, opts: &TlsOptions) -> Vec<TlsReport> {
    scan_legs(policy, host, opts, None).await
}

async fn scan_legs(
    policy: &Policy,
    host: &str,
    opts: &TlsOptions,
    mut progress: Option<&mut Progress>,
) -> Vec<TlsReport> {
    if opts.address.is_some() || !is_dns_name(host.trim_start_matches('[').trim_end_matches(']')) {
        return vec![scan_leg(policy, host, opts, progress).await];
    }
    let Ok(addrs) = clarypt_egress::resolve_all(policy, host, opts.port).await else {
        // Records the resolution error the usual way.
        return vec![scan_leg(policy, host, opts, progress).await];
    };
    let mut legs = Vec::new();
    for family in [IpFamily::Ipv4, IpFamily::Ipv6] {
        let Some(addr) = addrs.iter().find(|a| IpFamily::of(a.ip()) == family) else {
            continue;
        };
        let mut leg_opts = opts.clone();
        leg_opts.address = Some(addr.ip());
        if clarypt_egress::has_route(addr.ip()) {
            legs.push(scan_leg(policy, host, &leg_opts, progress.as_deref_mut()).await);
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
    scan_leg(policy, host, opts, None).await
}

// A group selection is a small reply on an already responsive TLS 1.3
// endpoint. Some edges leave the connection open without sending a byte.
// Reserve at most 20 seconds of the public check per family for these
// replies. Leave the original limits on actual handshakes and full scans.
fn group_target<'a>(target: &Target<'a>, timed: bool) -> Target<'a> {
    let mut selection = target.clone();
    if timed {
        selection.limits.exchange = target.limits.exchange.min(Duration::from_secs(1));
    }
    selection
}

// The public grade distinguishes standard, draft-only and absent PQ support.
// Silence must never turn an unknown answer into either negative finding.
fn group_timeout_affects_grade(results: &[GroupResult]) -> bool {
    let mut standard_timeout = false;
    let mut draft_timeout = false;
    let mut draft_selected = false;
    for r in results {
        let Some(group) = clarypt_core::NamedGroup::by_code(r.group).filter(|g| g.is_post_quantum()) else {
            continue;
        };
        match (&r.outcome, group.draft) {
            (GroupOutcome::Selected, false) => return false,
            (GroupOutcome::Selected, true) => draft_selected = true,
            (GroupOutcome::Refused(Refusal::NoAnswer), false) => standard_timeout = true,
            (GroupOutcome::Refused(Refusal::NoAnswer), true) => draft_timeout = true,
            _ => {}
        }
    }
    standard_timeout || (draft_timeout && !draft_selected)
}

async fn scan_leg(
    policy: &Policy,
    host: &str,
    opts: &TlsOptions,
    mut progress: Option<&mut Progress>,
) -> TlsReport {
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

    if let Some(p) = progress.as_deref_mut() {
        p.enter(TlsStage::Versions);
    }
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
    if let Some(p) = progress.as_deref_mut() {
        p.confirmed.extend_from_slice(&supported);
        p.enter(TlsStage::Suites);
    }
    for v in supported {
        match enumerate_suites(&target, v).await {
            Ok(scan) => {
                chains.extend(scan.chains.iter().cloned());
                report.suites.push(scan);
            }
            Err(e) => report.errors.push(format!("{v:?} suites: {e}")),
        }
    }

    if let Some(p) = progress.as_deref_mut() {
        p.enter(TlsStage::ClientAuth);
    }
    client_auth(&target, &mut report).await;

    if let Some(p) = progress.as_deref_mut() {
        p.enter(TlsStage::Groups);
    }
    if report.supports(TlsVersion::Tls13) {
        match probe_groups(&group_target(&target, progress.is_some())).await {
            Ok(results) => {
                if let Some(p) = progress.as_deref_mut() {
                    p.inconclusive_groups |= group_timeout_affects_grade(&results);
                }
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
                    if r.outcome == GroupOutcome::Refused(Refusal::NoAnswer) {
                        ev.note = Some("No response within the time limit".into());
                    }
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

    if let Some(p) = progress {
        p.enter(TlsStage::Certificates);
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

#[cfg(test)]
mod budget_tests {
    use super::*;

    #[test]
    fn silence_cannot_be_scored_as_missing_or_draft_only() {
        let silent = |group| GroupResult {
            group,
            outcome: GroupOutcome::Refused(Refusal::NoAnswer),
        };
        let selected = |group| GroupResult {
            group,
            outcome: GroupOutcome::Selected,
        };
        let standard = 0x11EC;
        let draft = 0x6399;
        let classical = 0x001D;
        assert!(group_timeout_affects_grade(&[
            silent(standard),
            selected(classical)
        ]));
        assert!(group_timeout_affects_grade(&[selected(draft), silent(standard)]));
        assert!(group_timeout_affects_grade(&[silent(draft)]));
        assert!(!group_timeout_affects_grade(&[
            silent(0x11ED),
            selected(standard)
        ]));
        assert!(!group_timeout_affects_grade(&[selected(draft), silent(0x639A)]));
        assert!(!group_timeout_affects_grade(&[silent(classical)]));
    }

    #[tokio::test]
    async fn unresolved_leg_keeps_only_verified_evidence() {
        let timed = with_budget(Duration::from_secs(1), async |progress| {
            progress.confirmed.push(TlsVersion::Tls13);
            progress.inconclusive_groups = true;
            Vec::new()
        })
        .await;
        assert!(matches!(timed.result, TimedResult::Timeout(v) if v == [TlsVersion::Tls13]));
    }

    #[tokio::test]
    async fn silent_group_replies_do_not_starve_later_checks() -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut policy = Policy::internet();
        policy.allow_test_loopback();
        let target = Target {
            policy: &policy,
            host: "127.0.0.1",
            port: listener.local_addr()?.port(),
            server_name: None,
            limits: Limits::default(),
            pause: Duration::from_millis(3),
            starttls: None,
        };
        let selection = group_target(&target, true);
        assert_eq!(selection.pause, target.pause);
        assert_eq!(selection.limits.connect, target.limits.connect);
        assert_eq!(
            group_target(&target, false).limits.exchange,
            Duration::from_secs(10)
        );
        let mut shorter = target.clone();
        shorter.limits.exchange = Duration::from_millis(50);
        assert_eq!(
            group_target(&shorter, true).limits.exchange,
            shorter.limits.exchange
        );

        let serve = async {
            let mut held = Vec::new();
            for i in 0..GROUPS.len() {
                let (mut socket, _) = listener.accept().await?;
                let mut header = [0; 5];
                socket.read_exact(&mut header).await?;
                let len = u16::from_be_bytes([header[3], header[4]]);
                socket.read_exact(&mut vec![0; usize::from(len)]).await?;
                if i < 4 {
                    held.push(socket);
                } else {
                    socket.write_all(&[21, 3, 3, 0, 2, 2, 40]).await?;
                }
            }
            Ok::<_, std::io::Error>(())
        };
        let (server, answers) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(serve, probe_groups(&selection))
        })
        .await?;
        server?;
        let results = answers?;
        assert_eq!(results.len(), GROUPS.len());
        for (i, r) in results.iter().enumerate() {
            assert_eq!(r.group, GROUPS[i].code);
            let expected = if i < 4 {
                Refusal::NoAnswer
            } else {
                Refusal::Alert { description: 40 }
            };
            assert_eq!(r.outcome, GroupOutcome::Refused(expected));
        }
        assert!(group_timeout_affects_grade(&results));
        Ok(())
    }

    #[tokio::test]
    async fn stalled_stage_keeps_only_confirmed_versions() {
        let timed = with_budget(Duration::from_millis(25), async |progress| {
            progress.enter(TlsStage::Versions);
            progress.confirmed.extend([TlsVersion::Tls12, TlsVersion::Tls12]);
            progress.enter(TlsStage::Suites);
            std::future::pending().await
        })
        .await;
        assert!(matches!(timed.result, TimedResult::Timeout(v) if v == [TlsVersion::Tls12]));
        assert!(matches!(timed.stages_ms.last(), Some((TlsStage::Suites, _))));
    }

    #[tokio::test]
    async fn stalled_resolution_has_no_evidence() {
        let timed = with_budget(Duration::from_millis(20), async |_| std::future::pending().await).await;
        assert!(matches!(timed.result, TimedResult::Timeout(v) if v.is_empty()));
        assert!(matches!(timed.stages_ms.as_slice(), [(TlsStage::Resolve, 20..)]));
    }
}
