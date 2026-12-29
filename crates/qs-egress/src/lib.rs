//! The one outbound network path for Clarypt.
//!
//! Every outbound HTTP request and raw TCP connection made by Clarypt code goes
//! through this crate. It resolves names itself, checks every resolved address
//! against a [`Policy`], and connects only to the address it checked, so DNS
//! rebinding cannot swap in a private address between check and connect.
//! Redirects are re-checked hop by hop, and proxies from the environment are
//! ignored because a proxy would bypass the check.
//!
//! The same rule is enforced again at the network layer (VPC egress rules); this
//! crate is the first line, not the only one.

pub mod dns;
mod ip;
mod policy;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::net::{TcpStream, UdpSocket};
use url::{Host, Url};

pub use ip::{ForbiddenReason, classify};
pub use policy::Policy;

#[derive(Debug, thiserror::Error)]
pub enum EgressError {
    #[error("destination {addr} is not allowed: {reason}")]
    Forbidden {
        addr: std::net::IpAddr,
        reason: ForbiddenReason,
    },
    #[error("scheme {0} is not allowed")]
    Scheme(String),
    #[error("URL has no host")]
    NoHost,
    #[error("name did not resolve to any address")]
    NoAddresses,
    #[error("too many redirects")]
    TooManyRedirects,
    #[error("response body exceeded {0} bytes")]
    BodyTooLarge(usize),
    #[error("timed out")]
    Timeout,
    #[error("DNS lookup failed: {0}")]
    Dns(#[source] std::io::Error),
    #[error("connect failed: {0}")]
    Connect(#[source] std::io::Error),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("writing the download failed: {0}")]
    Write(#[source] std::io::Error),
}

impl EgressError {
    /// A failure that may not happen on a second try: timeouts and connection
    /// problems, never a policy refusal.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Timeout | Self::Connect(_) | Self::Dns(_) => true,
            Self::Http(e) => {
                (e.is_timeout() || e.is_connect() || e.is_request())
                    && Self::forbidden_in(e as &(dyn std::error::Error + 'static)).is_none()
            }
            _ => false,
        }
    }

    /// Find an egress refusal anywhere in an error chain (reqwest wraps resolver and redirect errors).
    pub fn forbidden_in<'a>(err: &'a (dyn std::error::Error + 'static)) -> Option<&'a EgressError> {
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
        while let Some(e) = cur {
            if let Some(eg) = e.downcast_ref::<EgressError>()
                && matches!(
                    eg,
                    EgressError::Forbidden { .. } | EgressError::Scheme(_) | EgressError::TooManyRedirects
                )
            {
                return Some(eg);
            }
            cur = e.source();
        }
        None
    }
}

/// Resolve `host` and check every answer. Fails if any answer is forbidden:
/// a name that resolves to both public and private addresses is treated as hostile.
pub async fn resolve(policy: &Policy, host: &str, port: u16) -> Result<Vec<SocketAddr>, EgressError> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        policy.check(ip)?;
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(EgressError::Dns)?
        .collect();
    if addrs.is_empty() {
        return Err(EgressError::NoAddresses);
    }
    for a in &addrs {
        policy.check(a.ip())?;
    }
    Ok(addrs)
}

/// Every A and AAAA address of `host`, asked of DNS directly. The system resolver
/// leaves out AAAA records on a machine with no global IPv6 address, which would hide
/// a host's IPv6 leg from the scan report. Falls back to [`resolve`] when DNS gives
/// nothing, so names only in the hosts file still work.
pub async fn resolve_all(policy: &Policy, host: &str, port: u16) -> Result<Vec<SocketAddr>, EgressError> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<std::net::IpAddr>().is_err()
        && let Some(addrs) = lookup_both(bare, port).await
    {
        for a in &addrs {
            policy.check(a.ip())?;
        }
        return Ok(addrs);
    }
    resolve(policy, host, port).await
}

async fn lookup_both(name: &str, port: u16) -> Option<Vec<SocketAddr>> {
    let ips = dns::Dns::system().ok()?.ips(name).await.ok()?;
    Some(ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect())
}

/// Whether this machine has a route to `ip`. Asks the operating system for a route
/// by connecting a UDP socket, which sends no packet. A scanner with no IPv6 route
/// reports IPv6 legs as not assessed rather than as unreachable hosts.
pub fn has_route(ip: std::net::IpAddr) -> bool {
    let local: SocketAddr = if ip.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    std::net::UdpSocket::bind(local)
        .and_then(|s| s.connect(SocketAddr::new(ip, 9)))
        .is_ok()
}

/// Open a TCP connection to `host:port`, pinned to a checked address.
/// Returns the stream and the address actually used, for the evidence record.
pub async fn connect_tcp(
    policy: &Policy,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr), EgressError> {
    let addrs = resolve(policy, host, port).await?;
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok((stream, addr)),
            Ok(Err(e)) => last_err = Some(EgressError::Connect(e)),
            Err(_) => last_err = Some(EgressError::Timeout),
        }
    }
    Err(last_err.unwrap_or(EgressError::NoAddresses))
}

/// A UDP socket connected to `host:port`, pinned to a checked address. Datagrams
/// from any other source are dropped by the operating system.
pub async fn connect_udp(
    policy: &Policy,
    host: &str,
    port: u16,
) -> Result<(UdpSocket, SocketAddr), EgressError> {
    let addrs = resolve(policy, host, port).await?;
    let mut last_err = None;
    for addr in addrs {
        let local: SocketAddr = if addr.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let attempt = async {
            let socket = UdpSocket::bind(local).await?;
            socket.connect(addr).await?;
            Ok::<_, std::io::Error>(socket)
        };
        match attempt.await {
            Ok(socket) => return Ok((socket, addr)),
            Err(e) => last_err = Some(EgressError::Connect(e)),
        }
    }
    Err(last_err.unwrap_or(EgressError::NoAddresses))
}

/// Check a URL before a request or a redirect hop: scheme, and the host if it is an IP literal.
/// Names are checked at connect time by the pinned resolver.
pub fn check_url(policy: &Policy, url: &Url) -> Result<(), EgressError> {
    match url.scheme() {
        "https" => {}
        "http" if policy.allow_plain_http => {}
        other => return Err(EgressError::Scheme(other.to_owned())),
    }
    match url.host() {
        None => Err(EgressError::NoHost),
        Some(Host::Ipv4(ip)) => policy.check(ip.into()),
        Some(Host::Ipv6(ip)) => policy.check(ip.into()),
        Some(Host::Domain(_)) => Ok(()),
    }
}

#[derive(Debug)]
struct PinnedResolver {
    policy: Arc<Policy>,
}

impl Resolve for PinnedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = Arc::clone(&self.policy);
        Box::pin(async move {
            let addrs = resolve(&policy, name.as_str(), 0).await?;
            let addrs: Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// A reqwest builder bound to `policy`, for a caller that needs TLS settings of its own. Every name
/// is checked when it resolves. An address written in the URL itself never resolves, so the caller
/// passes each URL to [`check_url`] first.
pub fn client_builder(policy: &Policy) -> reqwest::ClientBuilder {
    let policy = Arc::new(policy.clone());
    let redirect_policy = Arc::clone(&policy);
    let max_redirects = policy.max_redirects;
    let (connect_timeout, request_timeout) = (policy.connect_timeout, policy.request_timeout);
    reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(PinnedResolver { policy }))
        // With no redirects allowed, a 3xx comes back as the response so the
        // caller can see it (HSTS on a redirect, MTA-STS refusing one).
        .redirect(if max_redirects == 0 {
            reqwest::redirect::Policy::none()
        } else {
            reqwest::redirect::Policy::custom(move |attempt| {
                if attempt.previous().len() >= max_redirects {
                    return attempt.error(EgressError::TooManyRedirects);
                }
                match check_url(&redirect_policy, attempt.url()) {
                    Ok(()) => attempt.follow(),
                    Err(e) => attempt.error(e),
                }
            })
        })
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
}

/// HTTP client bound to a policy.
#[derive(Debug, Clone)]
pub struct HttpClient {
    inner: reqwest::Client,
    policy: Arc<Policy>,
}

impl HttpClient {
    pub fn new(policy: Policy) -> Result<Self, EgressError> {
        let inner = client_builder(&policy)
            .user_agent(concat!(
                "Clarypt/",
                env!("CARGO_PKG_VERSION"),
                " (+https://clarypt.com/scanner)"
            ))
            .build()?;
        Ok(Self {
            inner,
            policy: Arc::new(policy),
        })
    }

    /// GET a URL and read at most `policy.max_body_bytes` of the body.
    pub async fn get(&self, url: &str) -> Result<(reqwest::StatusCode, Vec<u8>), EgressError> {
        self.get_with_headers(url, &[]).await
    }

    /// As [`HttpClient::get`], with extra request headers.
    pub async fn get_with_headers(
        &self,
        url: &str,
        headers: &[(&'static str, &str)],
    ) -> Result<(reqwest::StatusCode, Vec<u8>), EgressError> {
        let r = self.fetch(url, headers).await?;
        Ok((r.status, r.body))
    }

    /// GET a URL and keep only the status and headers. The body is never read,
    /// so its size does not matter.
    pub async fn fetch_headers(&self, url: &str) -> Result<Response, EgressError> {
        let url = Url::parse(url).map_err(|_| EgressError::NoHost)?;
        check_url(&self.policy, &url)?;
        let resp = self.inner.get(url).send().await?;
        let headers = resp.headers().clone();
        Ok(Response {
            status: resp.status(),
            content_type: headers
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            headers,
            body: Vec::new(),
        })
    }

    /// GET with the status, the media type and at most `policy.max_body_bytes` of the body.
    pub async fn fetch(&self, url: &str, headers: &[(&'static str, &str)]) -> Result<Response, EgressError> {
        let url = Url::parse(url).map_err(|_| EgressError::NoHost)?;
        check_url(&self.policy, &url)?;
        let mut req = self.inner.get(url);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        self.read(req.send().await?).await
    }

    /// POST `fields` as `application/x-www-form-urlencoded`, with the same checks and
    /// body limit as [`HttpClient::fetch`].
    pub async fn post_form(&self, url: &str, fields: &[(&str, &str)]) -> Result<Response, EgressError> {
        let url = Url::parse(url).map_err(|_| EgressError::NoHost)?;
        check_url(&self.policy, &url)?;
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        let req = self
            .inner
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body);
        self.read(req.send().await?).await
    }

    /// Send a request with any method, headers and body, with the same checks
    /// and body limit as [`HttpClient::fetch`].
    pub async fn send(
        &self,
        method: reqwest::Method,
        url: &str,
        headers: &[(&'static str, &str)],
        body: Option<Vec<u8>>,
    ) -> Result<Response, EgressError> {
        let url = Url::parse(url).map_err(|_| EgressError::NoHost)?;
        check_url(&self.policy, &url)?;
        let mut req = self.inner.request(method, url);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        if let Some(b) = body {
            req = req.body(b);
        }
        self.read(req.send().await?).await
    }

    /// GET a URL and write a successful body to `file`, at most `cap` bytes.
    /// Any other status comes back with its body read as by [`HttpClient::fetch`]
    /// and nothing written. Returns the response (empty body on success) and
    /// the bytes written. The policy's request timeout covers the whole download.
    pub async fn download(
        &self,
        url: &str,
        headers: &[(&'static str, &str)],
        file: &std::path::Path,
        cap: u64,
    ) -> Result<(Response, u64), EgressError> {
        use tokio::io::AsyncWriteExt;
        let url = Url::parse(url).map_err(|_| EgressError::NoHost)?;
        check_url(&self.policy, &url)?;
        let mut req = self.inner.get(url);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let mut resp = req.send().await?;
        if !resp.status().is_success() {
            return Ok((self.read(resp).await?, 0));
        }
        let mut out = tokio::fs::File::create(file).await.map_err(EgressError::Write)?;
        let mut written: u64 = 0;
        while let Some(chunk) = resp.chunk().await? {
            written += chunk.len() as u64;
            if written > cap {
                return Err(EgressError::BodyTooLarge(
                    usize::try_from(cap).unwrap_or(usize::MAX),
                ));
            }
            out.write_all(&chunk).await.map_err(EgressError::Write)?;
        }
        out.flush().await.map_err(EgressError::Write)?;
        let headers = resp.headers().clone();
        Ok((
            Response {
                status: resp.status(),
                content_type: headers
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
                headers,
                body: Vec::new(),
            },
            written,
        ))
    }

    async fn read(&self, mut resp: reqwest::Response) -> Result<Response, EgressError> {
        let status = resp.status();
        let headers = resp.headers().clone();
        let content_type = headers
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let cap = self.policy.max_body_bytes;
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if body.len() + chunk.len() > cap {
                return Err(EgressError::BodyTooLarge(cap));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Response {
            status,
            content_type,
            headers,
            body,
        })
    }
}

/// An HTTP response read in full.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: reqwest::StatusCode,
    /// The `Content-Type` header as sent.
    pub content_type: Option<String>,
    pub headers: reqwest::header::HeaderMap,
    pub body: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn literal_private_ip_is_refused() {
        let p = Policy::internet();
        for host in [
            "127.0.0.1",
            "10.1.2.3",
            "169.254.169.254",
            "[::1]",
            "[fd00:ec2::254]",
        ] {
            assert!(
                matches!(resolve(&p, host, 443).await, Err(EgressError::Forbidden { .. })),
                "{host}"
            );
        }
    }

    #[tokio::test]
    async fn udp_is_checked_like_tcp() {
        let p = Policy::internet();
        for host in ["127.0.0.1", "169.254.169.254", "localhost", "[::1]"] {
            assert!(
                matches!(
                    connect_udp(&p, host, 500).await,
                    Err(EgressError::Forbidden { .. })
                ),
                "{host}"
            );
        }
    }

    #[tokio::test]
    async fn localhost_name_is_refused() {
        let p = Policy::internet();
        assert!(matches!(
            resolve(&p, "localhost", 443).await,
            Err(EgressError::Forbidden { .. })
        ));
    }

    #[tokio::test]
    async fn an_address_typed_here_can_be_this_computer_but_never_the_metadata_service() {
        let p = Policy::typed_here();
        for host in [
            "127.0.0.1",
            "localhost",
            "10.1.2.3",
            "100.64.0.9",
            "[fd00::9]",
            "8.8.8.8",
        ] {
            assert!(resolve(&p, host, 443).await.is_ok(), "{host}");
        }
        for host in ["169.254.169.254", "[fe80::1]", "0.0.0.0", "224.0.0.1"] {
            assert!(
                matches!(resolve(&p, host, 443).await, Err(EgressError::Forbidden { .. })),
                "{host}"
            );
        }
        for (url, allowed) in [
            ("https://10.1.2.3/", true),
            ("http://10.1.2.3/", false),
            ("https://169.254.169.254/latest/meta-data/", false),
        ] {
            let url = Url::parse(url).ok();
            assert_eq!(url.is_some_and(|u| check_url(&p, &u).is_ok()), allowed);
        }
    }

    #[test]
    fn urls_are_checked() {
        let p = Policy::internet();
        let ok = Url::parse("https://example.com/").ok();
        assert!(ok.is_some_and(|u| check_url(&p, &u).is_ok()));
        let meta = Url::parse("http://169.254.169.254/latest/meta-data/").ok();
        assert!(meta.is_some_and(|u| check_url(&p, &u).is_err()));
        let file = Url::parse("file:///etc/passwd").ok();
        assert!(file.is_some_and(|u| matches!(check_url(&p, &u), Err(EgressError::Scheme(_)))));
        let mapped = Url::parse("https://[::ffff:127.0.0.1]/").ok();
        assert!(mapped.is_some_and(|u| check_url(&p, &u).is_err()));
        let decimal = Url::parse("http://2130706433/").ok(); // 127.0.0.1 in decimal form
        assert!(decimal.is_some_and(|u| check_url(&p, &u).is_err()));
    }

    #[tokio::test]
    async fn http_client_refuses_metadata_endpoint() {
        let Ok(c) = HttpClient::new(Policy::internet()) else {
            panic!("client build failed");
        };
        let r = c.get("https://169.254.169.254/").await;
        assert!(matches!(r, Err(EgressError::Forbidden { .. })));
    }

    #[tokio::test]
    async fn http_client_refuses_name_resolving_to_loopback() {
        let Ok(c) = HttpClient::new(Policy::internet()) else {
            panic!("client build failed");
        };
        let r = c.get("http://localhost:9/").await;
        let Err(EgressError::Http(e)) = r else {
            panic!("expected a refusal from the resolver, got {r:?}");
        };
        assert!(EgressError::forbidden_in(&e).is_some(), "{e:?}");
    }

    #[tokio::test]
    async fn redirect_to_internal_address_is_refused() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind failed");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("no local addr");
        };
        let server = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        let mut policy = Policy::internet();
        policy.test_allow = vec!["127.0.0.1/32".parse().unwrap_or_else(|_| panic!("cidr"))];
        let Ok(c) = HttpClient::new(policy) else {
            panic!("client build failed");
        };
        let r = c.get(&format!("http://{addr}/")).await;
        server.abort();
        let Err(EgressError::Http(e)) = r else {
            panic!("expected the redirect to be refused, got {r:?}");
        };
        assert!(
            matches!(EgressError::forbidden_in(&e), Some(EgressError::Forbidden { .. })),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn no_redirects_returns_the_redirect_with_its_headers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind failed");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("no local addr");
        };
        let server = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 301 Moved Permanently\r\nLocation: http://169.254.169.254/\r\nStrict-Transport-Security: max-age=63072000\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        let mut policy = Policy::internet();
        policy.max_redirects = 0;
        policy.test_allow = vec!["127.0.0.1/32".parse().unwrap_or_else(|_| panic!("cidr"))];
        let Ok(c) = HttpClient::new(policy) else {
            panic!("client build failed");
        };
        let r = c.fetch(&format!("http://{addr}/"), &[]).await;
        server.abort();
        let Ok(r) = r else {
            panic!("expected the redirect itself, got {r:?}");
        };
        assert_eq!(r.status.as_u16(), 301);
        assert_eq!(
            r.headers
                .get("strict-transport-security")
                .and_then(|v| v.to_str().ok()),
            Some("max-age=63072000")
        );
    }

    #[tokio::test]
    async fn lan_policy_allows_listed_range_only() {
        let Ok(p) = Policy::lan(&["192.168.10.0/24"]) else {
            panic!("bad cidr");
        };
        assert!(resolve(&p, "192.168.10.20", 443).await.is_ok());
        assert!(resolve(&p, "192.168.11.20", 443).await.is_err());
        assert!(resolve(&p, "169.254.169.254", 80).await.is_err());
        let Ok(p) = Policy::lan(&["127.0.0.0/8"]) else {
            panic!("bad cidr");
        };
        assert!(
            resolve(&p, "127.0.0.1", 80).await.is_err(),
            "loopback can never be listed"
        );
    }

    #[tokio::test]
    async fn internal_policy_refuses_the_internet() {
        let Ok(p) = Policy::internal(&["192.168.10.0/24"]) else {
            panic!("bad cidr");
        };
        assert!(resolve(&p, "192.168.10.20", 443).await.is_ok());
        assert!(resolve(&p, "192.168.11.20", 443).await.is_err());
        assert!(resolve(&p, "93.184.215.14", 443).await.is_err(), "public address");
        assert!(resolve(&p, "169.254.169.254", 80).await.is_err());
    }
}
