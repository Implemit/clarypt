//! Find a domain's TLS endpoints from DNS and Certificate Transparency.
//!
//! Discovery only lists candidates. Nothing here connects to a candidate; a
//! candidate is scanned only after the customer confirms it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use clarypt_egress::dns::{Dns, DnsError, Mx, Srv};
use clarypt_egress::{HttpClient, Policy};
use clarypt_tls::Starttls;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// More names than this from CT are cut, and the cut is reported.
pub const CT_MAX_NAMES: usize = 1000;
/// Address lookups run at most this many at a time.
const LOOKUPS_AT_ONCE: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub host: String,
    pub port: u16,
    /// e.g. `https`, `smtp`, `imaps`.
    pub service: String,
    /// The plaintext opening a scan runs first, if any.
    pub starttls: Option<Starttls>,
    /// The scanner can test this service.
    pub supported: bool,
    /// Where it was found, e.g. `dns:mx`, `dns:srv:_imaps._tcp`, `ct:crt.sh`.
    pub sources: Vec<String>,
    /// The host is the domain or under it. Others belong to a provider, such as a
    /// hosted mail service, and need the provider's permission to test.
    pub in_domain: bool,
    /// Whether the name has an address. `None` when not looked up.
    pub resolves: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    Found,
    /// The source answered with nothing for this domain.
    Empty,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceResult {
    pub source: String,
    pub state: SourceState,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Discovery {
    pub domain: String,
    pub candidates: Vec<Candidate>,
    /// Wildcard names seen in CT, without the `*.`. Hosts under them cannot be listed.
    pub wildcards: Vec<String>,
    pub sources: Vec<SourceResult>,
    /// Names CT listed under the domain, before the cut to [`CT_MAX_NAMES`].
    pub ct_names: usize,
    /// The domain has a null MX (RFC 7505): it accepts no mail.
    pub null_mx: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct DiscoverOptions {
    pub ct: bool,
    /// Look up each candidate's address.
    pub resolve: bool,
}

impl Default for DiscoverOptions {
    fn default() -> Self {
        Self {
            ct: true,
            resolve: true,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DiscoverError {
    #[error("{0:?} is not a domain name")]
    BadDomain(String),
    #[error("DNS is not available: {0}")]
    Dns(String),
}

/// SRV services worth asking for: label, service, plaintext opening, supported.
/// A `None` opening means TLS from the first byte.
const SRV_SERVICES: [(&str, &str, Option<Starttls>, bool); 13] = [
    ("_submission._tcp", "submission", Some(Starttls::Smtp), true),
    ("_submissions._tcp", "submissions", None, true),
    ("_imap._tcp", "imap", Some(Starttls::Imap), true),
    ("_imaps._tcp", "imaps", None, true),
    ("_pop3._tcp", "pop3", Some(Starttls::Pop3), true),
    ("_pop3s._tcp", "pop3s", None, true),
    ("_ldap._tcp", "ldap", Some(Starttls::Ldap), true),
    ("_autodiscover._tcp", "https", None, true),
    ("_caldavs._tcp", "https", None, true),
    ("_carddavs._tcp", "https", None, true),
    ("_sips._tcp", "sips", None, true),
    // XMPP negotiates TLS inside its own stream, which the scanner does not speak yet.
    ("_xmpp-client._tcp", "xmpp-client", None, false),
    ("_xmpp-server._tcp", "xmpp-server", None, false),
];

/// A lower-case DNS name of letters, digits, hyphens and underscores, with at
/// least two labels.
pub fn normalise_domain(input: &str) -> Option<String> {
    let d = input.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = d.split('.').collect();
    let ok = d.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        && d.parse::<std::net::IpAddr>().is_err();
    ok.then_some(d)
}

fn under(host: &str, domain: &str) -> bool {
    host == domain || host.strip_suffix(domain).is_some_and(|p| p.ends_with('.'))
}

#[derive(Default)]
struct Builder {
    domain: String,
    by_key: BTreeMap<(String, u16), Candidate>,
}

impl Builder {
    fn new(domain: &str) -> Self {
        Self {
            domain: domain.to_owned(),
            by_key: BTreeMap::new(),
        }
    }

    fn add(
        &mut self,
        host: &str,
        port: u16,
        service: &'static str,
        starttls: Option<Starttls>,
        supported: bool,
        source: String,
    ) {
        let Some(host) = normalise_domain(host) else {
            return;
        };
        let in_domain = under(&host, &self.domain);
        let c = self
            .by_key
            .entry((host.clone(), port))
            .or_insert_with(|| Candidate {
                host,
                port,
                service: service.into(),
                starttls,
                supported,
                sources: Vec::new(),
                in_domain,
                resolves: None,
            });
        if !c.sources.contains(&source) {
            c.sources.push(source);
        }
    }

    fn mx(&mut self, records: &[Mx]) -> bool {
        let mut null = false;
        for r in records {
            if r.exchange.is_empty() {
                null = true;
            } else {
                self.add(
                    &r.exchange,
                    25,
                    "smtp",
                    Some(Starttls::Smtp),
                    true,
                    "dns:mx".into(),
                );
            }
        }
        null
    }

    fn srv(
        &mut self,
        label: &str,
        service: &'static str,
        starttls: Option<Starttls>,
        supported: bool,
        records: &[Srv],
    ) {
        for r in records.iter().filter(|r| !r.target.is_empty() && r.port != 0) {
            self.add(
                &r.target,
                r.port,
                service,
                starttls,
                supported,
                format!("dns:srv:{label}"),
            );
        }
    }

    /// Hosts named in DNS first, then those only in CT; each group by name and port.
    fn finish(self) -> Vec<Candidate> {
        let mut out: Vec<Candidate> = self.by_key.into_values().collect();
        out.sort_by_key(|c| !c.sources.iter().any(|s| s.starts_with("dns:")));
        out
    }
}

/// Names from a crt.sh JSON answer that are the domain or under it: plain names,
/// and wildcard bases. Both sorted and without duplicates.
pub fn ct_names(json: &[u8], domain: &str) -> Result<(Vec<String>, Vec<String>), String> {
    let v: Value = serde_json::from_slice(json).map_err(|e| format!("not JSON: {e}"))?;
    let rows = v.as_array().ok_or("not a JSON list")?;
    let mut names = std::collections::BTreeSet::new();
    let mut wildcards = std::collections::BTreeSet::new();
    for row in rows {
        let fields = ["name_value", "common_name"].map(|k| row.get(k).and_then(Value::as_str).unwrap_or(""));
        for raw in fields.iter().flat_map(|f| f.split('\n')) {
            let raw = raw.trim();
            let (wild, name) = match raw.strip_prefix("*.") {
                Some(rest) => (true, rest),
                None => (false, raw),
            };
            let Some(name) = normalise_domain(name) else {
                continue;
            };
            if !under(&name, domain) {
                continue;
            }
            if wild {
                wildcards.insert(name);
            } else {
                names.insert(name);
            }
        }
    }
    Ok((names.into_iter().collect(), wildcards.into_iter().collect()))
}

fn crt_sh_url(domain: &str) -> String {
    // `%25` is `%`, crt.sh's wildcard. `domain` is already a checked DNS name.
    format!("https://crt.sh/?q=%25.{domain}&output=json&exclude=expired")
}

/// The rows crt.sh listed, retried while it is busy. crt.sh answers 502, and also
/// 200 with an empty list, when its database is busy; an empty list is returned
/// only if every try gave one.
async fn fetch_ct(domain: &str) -> Result<Vec<u8>, String> {
    let mut policy = Policy::internet();
    // crt.sh is slow and large domains have long answers.
    policy.max_body_bytes = 32 * 1024 * 1024;
    policy.request_timeout = Duration::from_secs(90);
    let client = HttpClient::new(policy).map_err(|e| e.to_string())?;
    let url = crt_sh_url(domain);
    let mut last = Err(String::new());
    for wait in [0, 3, 6, 12] {
        tokio::time::sleep(Duration::from_secs(wait)).await;
        match client
            .get_with_headers(&url, &[("accept", "application/json")])
            .await
        {
            Ok((status, body)) if status.is_success() => {
                if !is_empty_list(&body) {
                    return Ok(body);
                }
                last = Ok(body);
            }
            Ok((status, _)) if status.is_server_error() => {
                if last.is_err() {
                    last = Err(format!("crt.sh answered {status}"));
                }
            }
            Ok((status, _)) => return Err(format!("crt.sh answered {status}")),
            Err(e) if e.is_transient() => {
                if last.is_err() {
                    last = Err(e.to_string());
                }
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    last
}

fn is_empty_list(body: &[u8]) -> bool {
    body.iter().filter(|b| !b.is_ascii_whitespace()).eq(b"[]".iter())
}

fn result(source: impl Into<String>, state: SourceState, detail: Option<String>) -> SourceResult {
    SourceResult {
        source: source.into(),
        state,
        detail,
    }
}

fn dns_result(source: String, r: &Result<bool, DnsError>) -> SourceResult {
    match r {
        Ok(true) => result(source, SourceState::Found, None),
        Ok(false) | Err(DnsError::NotFound) => result(source, SourceState::Empty, None),
        Err(DnsError::Failed(e)) => result(source, SourceState::Failed, Some(e.clone())),
    }
}

pub async fn discover(domain: &str, opts: DiscoverOptions) -> Result<Discovery, DiscoverError> {
    let domain = normalise_domain(domain).ok_or_else(|| DiscoverError::BadDomain(domain.to_owned()))?;
    let dns = Dns::system().map_err(|e| DiscoverError::Dns(e.to_string()))?;
    let mut b = Builder::new(&domain);
    let mut sources = Vec::new();

    for host in [domain.clone(), format!("www.{domain}")] {
        let r = dns.ips(&host).await;
        if r.is_ok() {
            b.add(&host, 443, "https", None, true, "dns:address".into());
        }
        sources.push(dns_result(format!("dns:address:{host}"), &r.map(|_| true)));
    }

    let mx = dns.mx(&domain).await;
    let null_mx = match &mx {
        Ok(records) => b.mx(records),
        Err(_) => false,
    };
    sources.push(dns_result("dns:mx".into(), &mx.map(|r| !r.is_empty())));

    for (label, service, starttls, supported) in SRV_SERVICES {
        let r = dns.srv(&format!("{label}.{domain}")).await;
        if let Ok(records) = &r {
            b.srv(label, service, starttls, supported, records);
        }
        sources.push(dns_result(
            format!("dns:srv:{label}"),
            &r.map(|r| r.iter().any(|s| !s.target.is_empty())),
        ));
    }

    let mut wildcards = Vec::new();
    let mut ct_total = 0;
    if opts.ct {
        match fetch_ct(&domain).await.and_then(|body| ct_names(&body, &domain)) {
            Ok((names, wild)) => {
                ct_total = names.len();
                let (state, detail) = if names.is_empty() && wild.is_empty() {
                    (
                        SourceState::Empty,
                        Some("crt.sh listed no certificates. It also does this when busy, so this does not prove there are none.".to_owned()),
                    )
                } else if names.len() > CT_MAX_NAMES {
                    (
                        SourceState::Found,
                        Some(format!(
                            "{} names; the first {CT_MAX_NAMES} are listed",
                            names.len()
                        )),
                    )
                } else {
                    (SourceState::Found, None)
                };
                for n in names.iter().take(CT_MAX_NAMES) {
                    b.add(n, 443, "https", None, true, "ct:crt.sh".into());
                }
                wildcards = wild;
                sources.push(result("ct:crt.sh", state, detail));
            }
            Err(e) => sources.push(result("ct:crt.sh", SourceState::Failed, Some(e))),
        }
    } else {
        sources.push(result("ct:crt.sh", SourceState::Skipped, None));
    }

    let mut candidates = b.finish();
    if opts.resolve {
        resolve_all(&dns, &mut candidates).await;
    }
    Ok(Discovery {
        domain,
        candidates,
        wildcards,
        sources,
        ct_names: ct_total,
        null_mx,
    })
}

async fn resolve_all(dns: &Dns, candidates: &mut [Candidate]) {
    let mut hosts: Vec<String> = candidates.iter().map(|c| c.host.clone()).collect();
    hosts.sort();
    hosts.dedup();
    let limit = Arc::new(tokio::sync::Semaphore::new(LOOKUPS_AT_ONCE));
    let mut set = tokio::task::JoinSet::new();
    for host in hosts {
        let dns = dns.clone();
        let limit = Arc::clone(&limit);
        set.spawn(async move {
            let _permit = limit.acquire_owned().await;
            let r = dns.ips(&host).await;
            // A failed lookup says nothing either way.
            let known = match r {
                Ok(_) => Some(true),
                Err(DnsError::NotFound) => Some(false),
                Err(DnsError::Failed(_)) => None,
            };
            (host, known)
        });
    }
    let mut found = BTreeMap::new();
    while let Some(Ok((host, known))) = set.join_next().await {
        found.insert(host, known);
    }
    for c in candidates {
        c.resolves = found.get(&c.host).copied().flatten();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_are_checked() {
        assert_eq!(normalise_domain(" Example.COM. ").as_deref(), Some("example.com"));
        assert_eq!(
            normalise_domain("_dmarc.example.com").as_deref(),
            Some("_dmarc.example.com")
        );
        for bad in [
            "com",
            "",
            "a..b",
            "-a.com",
            "a-.com",
            "a b.com",
            "192.0.2.1",
            "a/b.com",
            "*.a.com",
        ] {
            assert_eq!(normalise_domain(bad), None, "{bad}");
        }
        assert!(under("a.example.com", "example.com"));
        assert!(under("example.com", "example.com"));
        assert!(!under("badexample.com", "example.com"));
        assert!(!under("example.com.evil.net", "example.com"));
    }

    #[test]
    fn ct_answer_is_filtered_to_the_domain() {
        let json = br#"[
            {"common_name": "www.example.com", "name_value": "www.example.com\nexample.com\n*.api.example.com"},
            {"common_name": "shop.example.com", "name_value": "Shop.Example.com\nother.net\nbadexample.com"},
            {"common_name": "x", "name_value": "bad name.example.com\n*.example.com"}
        ]"#;
        let (names, wild) = ct_names(json, "example.com").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(names, ["example.com", "shop.example.com", "www.example.com"]);
        assert_eq!(wild, ["api.example.com", "example.com"]);
        assert!(ct_names(b"{}", "example.com").is_err());
        assert!(ct_names(b"<html>", "example.com").is_err());
    }

    #[test]
    fn mx_and_srv_become_candidates() {
        let mut b = Builder::new("example.com");
        let null = b.mx(&[
            Mx {
                preference: 10,
                exchange: "aspmx.l.google.com".into(),
            },
            Mx {
                preference: 20,
                exchange: "mx2.example.com".into(),
            },
        ]);
        assert!(!null);
        b.srv(
            "_imaps._tcp",
            "imaps",
            None,
            true,
            &[
                Srv {
                    priority: 0,
                    weight: 1,
                    port: 993,
                    target: "mail.example.com".into(),
                },
                Srv {
                    priority: 0,
                    weight: 0,
                    port: 0,
                    target: String::new(),
                },
            ],
        );
        b.srv(
            "_submission._tcp",
            "submission",
            Some(Starttls::Smtp),
            true,
            &[Srv {
                priority: 0,
                weight: 1,
                port: 587,
                target: "mail.example.com".into(),
            }],
        );
        b.add("mail.example.com", 993, "imaps", None, true, "ct:crt.sh".into());
        let c = b.finish();
        let keys: Vec<(&str, u16, bool)> = c.iter().map(|c| (c.host.as_str(), c.port, c.in_domain)).collect();
        assert_eq!(
            keys,
            [
                ("aspmx.l.google.com", 25, false),
                ("mail.example.com", 587, true),
                ("mail.example.com", 993, true),
                ("mx2.example.com", 25, true),
            ]
        );
        let imaps = &c[2];
        assert_eq!(imaps.sources, ["dns:srv:_imaps._tcp", "ct:crt.sh"]);
        assert_eq!(c[0].starttls, Some(Starttls::Smtp));

        let mut n = Builder::new("example.com");
        assert!(n.mx(&[Mx {
            preference: 0,
            exchange: String::new()
        }]));
        assert!(n.finish().is_empty());
    }

    #[test]
    fn an_empty_list_is_recognised() {
        assert!(is_empty_list(b"[]"));
        assert!(is_empty_list(b" [ ]\n"));
        assert!(!is_empty_list(b"[{}]"));
        assert!(!is_empty_list(b""));
    }

    #[test]
    fn crt_sh_url_quotes_the_wildcard() {
        assert_eq!(
            crt_sh_url("example.com"),
            "https://crt.sh/?q=%25.example.com&output=json&exclude=expired"
        );
    }
}
