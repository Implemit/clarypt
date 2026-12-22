//! Inbound mail transport policy: MTA-STS (RFC 8461), TLS-RPT (RFC 8460) and DANE
//! for SMTP (RFC 7672).
//!
//! Everything here is public inbound posture: what a sending server on the
//! internet finds in DNS and at the policy URL. It says nothing about outbound
//! mail or private connectors, which need the mail platform's own settings.
//!
//! DANE counts only when DNSSEC validates the MX records, the MX host's
//! addresses and its TLSA records, checked here from the root trust anchor. A
//! resolver that cannot validate leaves DANE "not checked", never "missing".

use std::time::Duration;

use clarypt_egress::dns::{Checked, Dns, DnsError, Dnssec, Tlsa};
use clarypt_egress::{HttpClient, Policy};
use clarypt_tls::DaneMatch;
use serde::{Deserialize, Serialize};

use crate::discover::normalise_domain;
use crate::scan::TlsReport;

/// Shown with every result.
pub const SCOPE: &str = "Public inbound posture";

/// Senders may stop reading a policy here (RFC 8461 §3.3 suggests 64 KiB).
const POLICY_MAX_BYTES: usize = 64 * 1024;
const POLICY_TIMEOUT: Duration = Duration::from_secs(15);
/// More MX hosts than this are listed but not looked up.
const MX_MAX: usize = 10;
/// RFC 8461 §3.2: at most one year.
const MAX_AGE_LIMIT: u64 = 31_557_600;

fn fixed_scope() -> &'static str {
    SCOPE
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnssecState {
    Secure,
    Insecure,
    /// Signatures fail to verify.
    Bogus,
    /// The scanner's resolver could not validate.
    NotChecked,
}

impl DnssecState {
    fn of(d: Dnssec, validating: bool) -> Self {
        match d {
            _ if !validating => Self::NotChecked,
            Dnssec::Secure => Self::Secure,
            Dnssec::Insecure => Self::Insecure,
            Dnssec::Bogus => Self::Bogus,
            Dnssec::Indeterminate => Self::NotChecked,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StsMode {
    Enforce,
    Testing,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StsPolicy {
    pub mode: StsMode,
    pub mx: Vec<String>,
    pub max_age: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyState {
    /// No record for this mechanism.
    Absent,
    Valid,
    /// Published but unusable: senders act as if there were none.
    Invalid,
    /// The lookup failed, so nothing is known.
    NotChecked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtaSts {
    pub state: PolicyState,
    pub id: Option<String>,
    pub policy: Option<StsPolicy>,
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsRpt {
    pub state: PolicyState,
    /// Where reports go: `mailto:` and `https:` addresses.
    pub rua: Vec<String>,
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum DaneState {
    /// No TLSA records for this host, or a failed lookup that senders never
    /// make because the host is not DNSSEC-secure (RFC 7672 §2.2).
    None,
    /// TLSA records that DNSSEC validates, on an MX whose records validate too.
    Published,
    /// TLSA records exist but DNSSEC does not validate the chain to them.
    /// Senders ignore them.
    NotValidated(String),
    /// Every record uses a usage SMTP cannot use (PKIX-TA or PKIX-EE).
    Unusable,
    /// The TLSA lookup failed. Senders that use DANE hold mail for this host.
    LookupFailed(String),
    /// The scanner's resolver cannot validate DNSSEC.
    NotChecked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsaView {
    pub usage: u8,
    pub selector: u8,
    pub matching: u8,
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailHost {
    pub host: String,
    pub preference: u16,
    /// From the domain's A record because it has no MX records.
    pub implicit: bool,
    pub address_dnssec: DnssecState,
    /// Whether the MTA-STS policy names this host. `None` without a valid policy.
    pub sts_covered: Option<bool>,
    pub dane: DaneState,
    pub tlsa: Vec<TlsaView>,
    #[serde(skip)]
    pub tlsa_records: Vec<Tlsa>,
    /// One result per certificate chain the host presented. Empty until checked.
    pub dane_checks: Vec<DaneMatch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailPosture {
    pub domain: String,
    #[serde(skip_deserializing, default = "fixed_scope")]
    pub scope: &'static str,
    /// The scanner's resolver validated the root zone, so DNSSEC results are real.
    pub dnssec_validated: bool,
    /// The domain accepts no mail (RFC 7505).
    pub null_mx: bool,
    pub mx_dnssec: DnssecState,
    pub mx: Vec<MailHost>,
    pub mta_sts: MtaSts,
    pub tls_rpt: TlsRpt,
    /// Lookups that failed.
    pub errors: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum MailError {
    #[error("{0:?} is not a domain name")]
    BadDomain(String),
    #[error("DNS is not available: {0}")]
    Dns(String),
}

/// Look up the inbound mail posture of `domain`.
pub async fn mail_posture(domain: &str) -> Result<MailPosture, MailError> {
    let domain = normalise_domain(domain).ok_or_else(|| MailError::BadDomain(domain.to_owned()))?;
    let dns = Dns::validating_or_plain().map_err(|e| MailError::Dns(e.to_string()))?;
    let validating = dns.validates().await;
    let mut errors = Vec::new();

    let (mx_records, mx_dnssec, implicit) = match retry(|| dns.mx_checked(&domain)).await {
        Ok(c) => (c.records, DnssecState::of(c.dnssec, validating), false),
        Err(DnsError::NotFound) => (
            vec![clarypt_egress::dns::Mx {
                preference: 0,
                exchange: domain.clone(),
            }],
            DnssecState::NotChecked,
            true,
        ),
        Err(e) => {
            errors.push(format!("MX lookup: {e}"));
            (Vec::new(), DnssecState::NotChecked, false)
        }
    };
    let null_mx = !implicit && mx_records.len() == 1 && mx_records[0].exchange.is_empty();

    let mta_sts = mta_sts(&dns, &domain).await;
    let tls_rpt = tls_rpt(&dns, &domain).await;

    let mut hosts = Vec::new();
    if !null_mx {
        for (i, mx) in mx_records.iter().enumerate() {
            if mx.exchange.is_empty() {
                continue;
            }
            if i >= MX_MAX {
                errors.push(format!(
                    "{} more MX hosts were not looked up",
                    mx_records.len() - MX_MAX
                ));
                break;
            }
            let host = mail_host(&dns, mx, implicit, mx_dnssec, validating, &mut errors).await;
            hosts.push(host);
        }
    }
    let mut posture = MailPosture {
        domain,
        scope: SCOPE,
        dnssec_validated: validating,
        null_mx,
        mx_dnssec,
        mx: hosts,
        mta_sts,
        tls_rpt,
        errors,
    };
    cover(&mut posture);
    Ok(posture)
}

async fn retry<T, F, Fut>(f: F) -> Result<T, DnsError>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<T, DnsError>>,
{
    match f().await {
        Err(DnsError::Failed(_)) => {
            tokio::time::sleep(Duration::from_secs(1)).await;
            f().await
        }
        other => other,
    }
}

/// What a failed TLSA lookup says about a mail host.
fn failed_tlsa(
    error: String,
    mx_dnssec: DnssecState,
    address_dnssec: DnssecState,
    implicit: bool,
    validating: bool,
) -> DaneState {
    // Without proof either way there is no knowing whether senders would look, so
    // a failed lookup says nothing about the domain.
    if !validating
        || address_dnssec == DnssecState::NotChecked
        || (!implicit && mx_dnssec == DnssecState::NotChecked)
    {
        return DaneState::NotChecked;
    }
    // RFC 7672 §2.2: senders look up TLSA only when the MX records (unless
    // implicit) and the host's addresses validate. Elsewhere a failed lookup
    // changes nothing for them, and unsigned zones often answer it badly.
    let senders_look =
        (implicit || mx_dnssec == DnssecState::Secure) && address_dnssec == DnssecState::Secure;
    if senders_look {
        DaneState::LookupFailed(error)
    } else {
        DaneState::None
    }
}

async fn mail_host(
    dns: &Dns,
    mx: &clarypt_egress::dns::Mx,
    implicit: bool,
    mx_dnssec: DnssecState,
    validating: bool,
    errors: &mut Vec<String>,
) -> MailHost {
    let address_dnssec = match retry(|| dns.ips_checked(&mx.exchange)).await {
        Ok(c) => DnssecState::of(c.dnssec, validating),
        Err(DnsError::NotFound) => {
            errors.push(format!("{} has no address in DNS", mx.exchange));
            DnssecState::NotChecked
        }
        Err(e) => {
            errors.push(format!("{} address lookup: {e}", mx.exchange));
            DnssecState::NotChecked
        }
    };
    let name = format!("_25._tcp.{}", mx.exchange);
    let (dane, records) = match retry(|| dns.tlsa(&name)).await {
        Err(DnsError::NotFound) => (DaneState::None, Vec::new()),
        Err(DnsError::Failed(e)) => (
            failed_tlsa(e, mx_dnssec, address_dnssec, implicit, validating),
            Vec::new(),
        ),
        Ok(Checked { records, .. }) if records.is_empty() => (DaneState::None, Vec::new()),
        Ok(c) => (
            dane_state(&c, mx_dnssec, address_dnssec, implicit, validating),
            c.records,
        ),
    };
    MailHost {
        host: mx.exchange.clone(),
        preference: mx.preference,
        implicit,
        address_dnssec,
        sts_covered: None,
        dane,
        tlsa: records
            .iter()
            .map(|r| TlsaView {
                usage: r.usage,
                selector: r.selector,
                matching: r.matching,
                data: hex(&r.data),
            })
            .collect(),
        tlsa_records: records,
        dane_checks: Vec::new(),
    }
}

/// RFC 7672 §2.2: TLSA records apply only when the MX records (unless implicit),
/// the host's addresses and the TLSA records all validate.
fn dane_state(
    tlsa: &Checked<Tlsa>,
    mx: DnssecState,
    address: DnssecState,
    implicit: bool,
    validating: bool,
) -> DaneState {
    if !validating {
        return DaneState::NotChecked;
    }
    let tlsa_state = DnssecState::of(tlsa.dnssec, true);
    // Records the resolver could not check prove nothing either way.
    let unchecked = (!implicit && mx == DnssecState::NotChecked)
        || address == DnssecState::NotChecked
        || tlsa_state == DnssecState::NotChecked;
    if unchecked {
        return DaneState::NotChecked;
    }
    let not_secure = [
        (!implicit && mx != DnssecState::Secure, "MX records"),
        (address != DnssecState::Secure, "host addresses"),
        (tlsa_state != DnssecState::Secure, "TLSA records"),
    ];
    let unsigned: Vec<&str> = not_secure
        .iter()
        .filter(|(bad, _)| *bad)
        .map(|(_, what)| *what)
        .collect();
    if !unsigned.is_empty() {
        return DaneState::NotValidated(format!("DNSSEC does not validate the {}", unsigned.join(", ")));
    }
    if !tlsa.records.iter().any(clarypt_tls::dane::usable) {
        return DaneState::Unusable;
    }
    DaneState::Published
}

/// Mark which MX hosts the MTA-STS policy names.
fn cover(p: &mut MailPosture) {
    let patterns = match (&p.mta_sts.state, &p.mta_sts.policy) {
        (PolicyState::Valid, Some(policy)) if policy.mode != StsMode::None => Some(&policy.mx),
        _ => None,
    };
    for h in &mut p.mx {
        h.sts_covered = patterns.map(|ps| ps.iter().any(|pat| mx_matches(pat, &h.host)));
    }
}

/// Check the certificate chains a host presented on port 25 against its TLSA records.
/// Only hosts whose DANE state is `Published` are checked.
pub fn check_dane(p: &mut MailPosture, host: &str, legs: &[TlsReport], now: u64) {
    let Some(h) = p.mx.iter_mut().find(|h| h.host == host) else {
        return;
    };
    if h.dane != DaneState::Published {
        return;
    }
    h.dane_checks = legs
        .iter()
        .flat_map(|leg| &leg.chains)
        .map(|c| clarypt_tls::dane::check(&h.tlsa_records, &c.der, host, now))
        .collect();
    if h.dane_checks.is_empty() {
        h.dane_checks.push(DaneMatch::NotChecked);
    }
}

async fn mta_sts(dns: &Dns, domain: &str) -> MtaSts {
    let mut out = MtaSts {
        state: PolicyState::Absent,
        id: None,
        policy: None,
        problems: Vec::new(),
    };
    let name = format!("_mta-sts.{domain}");
    let records = match retry(|| dns.txt(&name)).await {
        Ok(c) => c.records,
        Err(DnsError::NotFound) => return out,
        Err(e) => {
            out.state = PolicyState::NotChecked;
            out.problems.push(format!("TXT lookup failed: {e}"));
            return out;
        }
    };
    match parse_sts_record(&records) {
        Ok(None) => return out,
        Ok(Some(id)) => out.id = Some(id),
        Err(problem) => {
            out.state = PolicyState::Invalid;
            out.problems.push(problem);
            return out;
        }
    }
    let url = format!("https://mta-sts.{domain}/.well-known/mta-sts.txt");
    match fetch_policy(&url).await {
        Ok(body) => match parse_sts_policy(&body) {
            Ok(policy) => {
                out.state = PolicyState::Valid;
                out.policy = Some(policy);
            }
            Err(problems) => {
                out.state = PolicyState::Invalid;
                out.problems = problems;
            }
        },
        Err(problem) => {
            out.state = PolicyState::Invalid;
            out.problems.push(problem);
        }
    }
    out
}

async fn fetch_policy(url: &str) -> Result<String, String> {
    let mut policy = Policy::internet();
    policy.allow_plain_http = false;
    // RFC 8461 §3.3: senders do not follow redirects.
    policy.max_redirects = 0;
    policy.max_body_bytes = POLICY_MAX_BYTES;
    policy.request_timeout = POLICY_TIMEOUT;
    let client = HttpClient::new(policy).map_err(|e| e.to_string())?;
    let r = client
        .fetch(url, &[])
        .await
        .map_err(|e| format!("{url} could not be fetched: {e}"))?;
    if r.status.is_redirection() {
        return Err(format!("{url} redirects. Senders do not follow redirects."));
    }
    if !r.status.is_success() {
        return Err(format!("{url} answered HTTP {}", r.status.as_u16()));
    }
    let media = r
        .content_type
        .as_deref()
        .and_then(|c| c.split(';').next())
        .map(|m| m.trim().to_ascii_lowercase());
    if media.as_deref() != Some("text/plain") {
        return Err(format!(
            "{url} is served as {}, not text/plain. Senders that check the media type ignore it.",
            r.content_type.as_deref().unwrap_or("no media type")
        ));
    }
    String::from_utf8(r.body).map_err(|_| format!("{url} is not UTF-8 text"))
}

/// Split `k=v; k=v` fields. Returns `None` when any field has no `=`.
fn fields(record: &str) -> Option<Vec<(&str, &str)>> {
    record
        .split(';')
        .map(str::trim)
        .filter(|f| !f.is_empty())
        .map(|f| f.split_once('=').map(|(k, v)| (k.trim(), v.trim())))
        .collect()
}

/// The policy id from the `_mta-sts` TXT records. `Ok(None)` when none is an
/// MTA-STS record; `Err` when senders would ignore the records (RFC 8461 §3.1).
pub fn parse_sts_record(records: &[String]) -> Result<Option<String>, String> {
    let sts: Vec<&String> = records
        .iter()
        .filter(|r| r.trim_start().starts_with("v=STSv1"))
        .collect();
    let record = match sts.as_slice() {
        [] => return Ok(None),
        [one] => *one,
        _ => {
            return Err(format!(
                "{} MTA-STS TXT records. Senders ignore all of them when there is more than one.",
                sts.len()
            ));
        }
    };
    let bad = || format!("TXT record {record:?} is not valid MTA-STS");
    let fs = fields(record).ok_or_else(bad)?;
    if fs.first() != Some(&("v", "STSv1")) {
        return Err(bad());
    }
    let id = fs
        .iter()
        .find(|(k, _)| *k == "id")
        .map(|(_, v)| *v)
        .filter(|v| (1..=32).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric()))
        .ok_or_else(|| format!("TXT record {record:?} has no valid id (1 to 32 letters and digits)"))?;
    Ok(Some(id.to_owned()))
}

/// Parse a policy file (RFC 8461 §3.2). Returns every problem found.
pub fn parse_sts_policy(body: &str) -> Result<StsPolicy, Vec<String>> {
    let mut version = None;
    let mut mode = None;
    let mut max_age = None;
    let mut mx = Vec::new();
    for line in body.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "version" => version = Some(v.to_owned()),
            "mode" => mode = Some(v.to_owned()),
            "max_age" => max_age = Some(v.to_owned()),
            "mx" => mx.push(v.to_ascii_lowercase()),
            _ => {}
        }
    }
    let mut problems = Vec::new();
    if version.as_deref() != Some("STSv1") {
        problems.push("Policy has no \"version: STSv1\" line".to_owned());
    }
    let mode = match mode.as_deref() {
        Some("enforce") => Some(StsMode::Enforce),
        Some("testing") => Some(StsMode::Testing),
        Some("none") => Some(StsMode::None),
        Some(other) => {
            problems.push(format!("Policy mode {other:?} is not enforce, testing or none"));
            None
        }
        None => {
            problems.push("Policy has no mode".to_owned());
            None
        }
    };
    let max_age = match max_age.as_deref().map(str::parse::<u64>) {
        Some(Ok(n)) if n <= MAX_AGE_LIMIT => Some(n),
        Some(_) => {
            problems.push(format!(
                "Policy max_age must be a whole number of seconds up to {MAX_AGE_LIMIT}"
            ));
            None
        }
        None => {
            problems.push("Policy has no max_age".to_owned());
            None
        }
    };
    if mx.is_empty() && mode != Some(StsMode::None) {
        problems.push("Policy lists no mx hosts".to_owned());
    }
    match (mode, max_age) {
        (Some(mode), Some(max_age)) if problems.is_empty() => Ok(StsPolicy { mode, mx, max_age }),
        _ => Err(problems),
    }
}

/// RFC 8461 §4.1: an exact name, or `*.` matching exactly one leftmost label.
pub fn mx_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(suffix) => host
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
        None => pattern == host,
    }
}

async fn tls_rpt(dns: &Dns, domain: &str) -> TlsRpt {
    let name = format!("_smtp._tls.{domain}");
    match retry(|| dns.txt(&name)).await {
        Ok(c) => parse_tls_rpt(&c.records),
        Err(DnsError::NotFound) => parse_tls_rpt(&[]),
        Err(e) => TlsRpt {
            state: PolicyState::NotChecked,
            rua: Vec::new(),
            problems: vec![format!("TXT lookup failed: {e}")],
        },
    }
}

/// Parse the `_smtp._tls` TXT records (RFC 8460 §3).
pub fn parse_tls_rpt(records: &[String]) -> TlsRpt {
    let mut out = TlsRpt {
        state: PolicyState::Absent,
        rua: Vec::new(),
        problems: Vec::new(),
    };
    let rpt: Vec<&String> = records
        .iter()
        .filter(|r| r.trim_start().starts_with("v=TLSRPTv1"))
        .collect();
    let record = match rpt.as_slice() {
        [] => return out,
        [one] => *one,
        _ => {
            out.state = PolicyState::Invalid;
            out.problems.push(format!(
                "{} TLS-RPT TXT records. Senders ignore all of them when there is more than one.",
                rpt.len()
            ));
            return out;
        }
    };
    let fs = fields(record).unwrap_or_default();
    let rua: Vec<String> = fs
        .iter()
        .find(|(k, _)| *k == "rua")
        .map(|(_, v)| {
            v.split(',')
                .map(|u| u.trim().to_owned())
                .filter(|u| !u.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let bad: Vec<&String> = rua
        .iter()
        .filter(|u| {
            let lower = u.to_ascii_lowercase();
            !(lower.starts_with("mailto:") && u.len() > 7 || lower.starts_with("https://") && u.len() > 8)
        })
        .collect();
    if fs.first() != Some(&("v", "TLSRPTv1")) {
        out.problems
            .push(format!("TXT record {record:?} is not valid TLS-RPT"));
    } else if rua.is_empty() {
        out.problems.push("TLS-RPT record has no rua address".to_owned());
    } else if !bad.is_empty() {
        out.problems.push(format!(
            "TLS-RPT addresses must start with mailto: or https:// ({})",
            bad.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
        ));
    }
    out.state = if out.problems.is_empty() {
        PolicyState::Valid
    } else {
        PolicyState::Invalid
    };
    out.rua = rua;
    out
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn sts_records() {
        assert_eq!(
            parse_sts_record(&s(&["v=STSv1; id=20190429T010101;"])),
            Ok(Some("20190429T010101".into()))
        );
        assert_eq!(parse_sts_record(&s(&["v=spf1 -all"])), Ok(None));
        assert_eq!(parse_sts_record(&[]), Ok(None));
        assert!(parse_sts_record(&s(&["v=STSv1; id=1", "v=STSv1; id=2"])).is_err());
        assert!(parse_sts_record(&s(&["v=STSv1;"])).is_err());
        assert!(parse_sts_record(&s(&["v=STSv1; id=has-dash"])).is_err());
        assert!(parse_sts_record(&s(&["v=STSv1; id=123456789012345678901234567890123"])).is_err());
    }

    #[test]
    fn sts_policies() {
        let p = parse_sts_policy(
            "version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net\r\nmax_age: 604800\r\n",
        );
        assert_eq!(
            p,
            Ok(StsPolicy {
                mode: StsMode::Enforce,
                mx: s(&["mail.example.com", "*.example.net"]),
                max_age: 604_800
            })
        );
        let none = parse_sts_policy("version: STSv1\nmode: none\nmax_age: 86400\n");
        assert!(none.is_ok_and(|p| p.mode == StsMode::None));
        let bad = parse_sts_policy("version: STSv2\nmode: strict\nmax_age: 99999999999\n");
        assert_eq!(bad.map_err(|p| p.len()), Err(4));
        assert!(parse_sts_policy("<html>not found</html>").is_err());
    }

    #[test]
    fn mx_patterns() {
        assert!(mx_matches("mail.example.com", "MAIL.example.com."));
        assert!(mx_matches("*.example.com", "mx1.example.com"));
        assert!(!mx_matches("*.example.com", "a.b.example.com"));
        assert!(!mx_matches("*.example.com", "example.com"));
        assert!(!mx_matches("mail.example.com", "mx.example.com"));
    }

    #[test]
    fn tls_rpt_records() {
        let ok = parse_tls_rpt(&s(&[
            "v=TLSRPTv1; rua=mailto:tls@example.com,https://r.example.com/x",
        ]));
        assert_eq!(ok.state, PolicyState::Valid);
        assert_eq!(ok.rua.len(), 2);
        assert_eq!(parse_tls_rpt(&s(&["v=spf1 -all"])).state, PolicyState::Absent);
        assert_eq!(parse_tls_rpt(&s(&["v=TLSRPTv1;"])).state, PolicyState::Invalid);
        assert_eq!(
            parse_tls_rpt(&s(&["v=TLSRPTv1; rua=ftp://x"])).state,
            PolicyState::Invalid
        );
        assert_eq!(
            parse_tls_rpt(&s(&["v=TLSRPTv1; rua=mailto:a@b", "v=TLSRPTv1; rua=mailto:c@d"])).state,
            PolicyState::Invalid
        );
    }

    fn checked(dnssec: Dnssec, usage: u8) -> Checked<Tlsa> {
        Checked {
            records: vec![Tlsa {
                usage,
                selector: 1,
                matching: 1,
                data: vec![0; 32],
            }],
            dnssec,
        }
    }

    #[test]
    fn dane_needs_every_link_secure() {
        use DnssecState::{Insecure, Secure};
        let ok = checked(Dnssec::Secure, 3);
        assert_eq!(dane_state(&ok, Secure, Secure, false, true), DaneState::Published);
        assert_eq!(
            dane_state(&ok, Secure, Secure, false, false),
            DaneState::NotChecked
        );
        assert_eq!(
            dane_state(&ok, Insecure, Secure, false, true),
            DaneState::NotValidated("DNSSEC does not validate the MX records".into())
        );
        // An implicit MX has no MX records to validate.
        assert_eq!(
            dane_state(&ok, Insecure, Secure, true, true),
            DaneState::Published
        );
        assert!(matches!(
            dane_state(&checked(Dnssec::Insecure, 3), Secure, Insecure, false, true),
            DaneState::NotValidated(d) if d.contains("host addresses, TLSA records")
        ));
        assert_eq!(
            dane_state(&checked(Dnssec::Secure, 1), Secure, Secure, false, true),
            DaneState::Unusable
        );
    }

    #[test]
    fn failed_tlsa_lookups() {
        use DnssecState::{Insecure, NotChecked, Secure};
        let e = || "SERVFAIL".to_owned();
        // A resolver that cannot validate: unknown, so no finding.
        assert_eq!(
            failed_tlsa(e(), Secure, Secure, false, false),
            DaneState::NotChecked
        );
        assert_eq!(
            failed_tlsa(e(), NotChecked, Secure, false, true),
            DaneState::NotChecked
        );
        assert_eq!(
            failed_tlsa(e(), Secure, NotChecked, true, true),
            DaneState::NotChecked
        );
        // Unsigned: senders never look, so the failure changes nothing.
        assert_eq!(failed_tlsa(e(), Insecure, Insecure, false, true), DaneState::None);
        assert_eq!(failed_tlsa(e(), Insecure, Secure, false, true), DaneState::None);
        // Signed all the way: senders look and would fail.
        assert_eq!(
            failed_tlsa(e(), Secure, Secure, false, true),
            DaneState::LookupFailed("SERVFAIL".into())
        );
        assert_eq!(
            failed_tlsa(e(), NotChecked, Secure, true, true),
            DaneState::LookupFailed("SERVFAIL".into())
        );
    }

    #[test]
    fn records_the_resolver_could_not_check_prove_nothing() {
        use DnssecState::{NotChecked, Secure};
        // A resolver that drops the proof records: no DANE finding either way.
        assert_eq!(
            dane_state(
                &checked(Dnssec::Indeterminate, 3),
                NotChecked,
                NotChecked,
                false,
                true
            ),
            DaneState::NotChecked
        );
        assert_eq!(
            dane_state(&checked(Dnssec::Indeterminate, 3), Secure, Secure, false, true),
            DaneState::NotChecked
        );
        assert_eq!(
            dane_state(&checked(Dnssec::Secure, 3), NotChecked, Secure, true, true),
            DaneState::Published
        );
    }
}
