//! One probe of one endpoint: which kind, how it runs, and what it found.
//!
//! The hosted scanner and the agent run the same code here. A [`Report`] can be
//! written out as JSON and read back, so an agent can send what it saw and the
//! server can apply its own rules to it. Reading one back looks every algorithm
//! up in this build's tables and refuses names they do not hold.

use std::time::Duration;

use clarypt_egress::Policy;
use clarypt_tls::Starttls;
use serde::{Deserialize, Serialize};

use crate::mail::{MailPosture, mail_posture};
use crate::oidc::{OidcPosture, oidc_posture};
use crate::saml::{SamlPosture, saml_posture};
use crate::{
    Finding, IkeOptions, IkeReport, KexEvidence, SshServer, TlsOptions, TlsReport, confirm_ssh, ike_findings,
    legs_findings, mail_findings, oidc_findings, probe_ssh, saml_findings, scan_ike, scan_tls_legs,
    ssh_findings,
};

/// How an endpoint is assessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// TLS from the first byte, or after a plaintext opening.
    Tls(Option<Starttls>),
    /// SSH identification, KEXINIT, and key exchanges to confirm.
    Ssh,
    /// IKEv2 proposals over UDP.
    Ike,
    /// A domain's inbound mail posture: MX, MTA-STS, TLS-RPT and DANE records, and
    /// the public MTA-STS policy file. Nothing is sent to the mail servers.
    Mail,
    /// An OpenID Connect issuer: its discovery document and the signing keys it
    /// publishes. The asset's identifier is the issuer URL.
    Oidc,
    /// SAML 2.0 metadata: signing and encryption certificates and the metadata's own
    /// signature. The asset's identifier is the metadata URL.
    Saml,
}

/// Protocol names as assets store them, with their probe.
const PROTOCOLS: [(&str, Probe); 14] = [
    ("tls", Probe::Tls(None)),
    ("smtp", Probe::Tls(Some(Starttls::Smtp))),
    ("imap", Probe::Tls(Some(Starttls::Imap))),
    ("pop3", Probe::Tls(Some(Starttls::Pop3))),
    ("ftp", Probe::Tls(Some(Starttls::Ftp))),
    ("ldap", Probe::Tls(Some(Starttls::Ldap))),
    ("postgres", Probe::Tls(Some(Starttls::Postgres))),
    ("mysql", Probe::Tls(Some(Starttls::Mysql))),
    ("rdp", Probe::Tls(Some(Starttls::Rdp))),
    ("ssh", Probe::Ssh),
    ("ike", Probe::Ike),
    ("mail", Probe::Mail),
    ("oidc", Probe::Oidc),
    ("saml", Probe::Saml),
];

impl Probe {
    /// `None` for protocols that cannot be assessed.
    pub fn of(protocol: &str) -> Option<Self> {
        PROTOCOLS.iter().find(|(n, _)| *n == protocol).map(|(_, p)| *p)
    }

    /// The protocol name an asset stores.
    pub fn protocol(self) -> &'static str {
        PROTOCOLS
            .iter()
            .find(|(_, p)| *p == self)
            .map_or("tls", |(n, _)| n)
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Tls(s) => s.map_or(443, Starttls::default_port),
            Self::Ssh => 22,
            Self::Ike => 500,
            Self::Mail => 25,
            Self::Oidc | Self::Saml => 443,
        }
    }

    /// Whether the asset names a URL rather than a host: identity metadata.
    pub const fn is_url(self) -> bool {
        matches!(self, Self::Oidc | Self::Saml)
    }

    /// Whether the probe reads only what is published for anyone to read, so it
    /// needs no authorisation to test: mail records and identity metadata.
    pub const fn reads_public(self) -> bool {
        matches!(self, Self::Mail | Self::Oidc | Self::Saml)
    }

    /// The probe for a port on a host nobody has described: the protocol whose
    /// usual port it is, else TLS from the first byte.
    pub fn for_port(port: u16) -> Self {
        PROTOCOLS
            .iter()
            .map(|(_, p)| *p)
            .filter(|p| !p.is_url())
            .find(|p| p.default_port() == port)
            .unwrap_or(Self::Tls(None))
    }
}

/// What an SSH probe saw.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct SshResult {
    pub server: Option<SshServer>,
    pub kex: Vec<KexEvidence>,
    pub error: Option<String>,
}

/// The result of one probe.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Report {
    /// One leg per address family.
    Tls(Vec<TlsReport>),
    Ssh(SshResult),
    Ike(IkeReport),
    /// The posture, or why it could not be read. Never sent by an agent.
    #[serde(skip)]
    Mail(Result<MailPosture, String>),
    /// Never sent by an agent.
    #[serde(skip)]
    Oidc(OidcPosture),
    /// Never sent by an agent.
    #[serde(skip)]
    Saml(SamlPosture),
}

/// One endpoint's result as an agent sends it. The server picks the probe from
/// the port and refuses a report of another kind.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub host: String,
    pub port: u16,
    pub report: Report,
}

/// Run the probe. Every connection goes through `policy`.
pub async fn run(policy: &Policy, host: &str, port: u16, probe: Probe) -> Report {
    const CONNECT: Duration = Duration::from_secs(5);
    const EXCHANGE: Duration = Duration::from_secs(10);
    match probe {
        Probe::Tls(starttls) => {
            let mut opts = TlsOptions::new(port);
            opts.starttls = starttls;
            Report::Tls(scan_tls_legs(policy, host, &opts).await)
        }
        Probe::Ssh => match probe_ssh(policy, host, port, CONNECT, EXCHANGE).await {
            Ok(server) => {
                let kex = confirm_ssh(policy, &server, CONNECT, EXCHANGE, Duration::from_millis(50)).await;
                Report::Ssh(SshResult {
                    server: Some(server),
                    kex,
                    error: None,
                })
            }
            Err(e) => Report::Ssh(SshResult {
                error: Some(e.to_string()),
                ..SshResult::default()
            }),
        },
        Probe::Ike => {
            let opts = IkeOptions {
                port,
                ..IkeOptions::default()
            };
            Report::Ike(scan_ike(policy, host, &opts).await)
        }
        Probe::Mail => Report::Mail(mail_posture(host).await.map_err(|e| e.to_string())),
        Probe::Oidc => Report::Oidc(oidc_posture(policy, Some(host), None).await),
        Probe::Saml => Report::Saml(saml_posture(policy, host).await),
    }
}

impl Report {
    /// What a probe of `probe`'s kind records for an endpoint that did not
    /// answer at all, such as one an agent no longer reached on its last sweep.
    pub fn silent(probe: Probe, host: &str, port: u16) -> Self {
        match probe {
            Probe::Tls(_) => Self::Tls(Vec::new()),
            Probe::Ssh => Self::Ssh(SshResult {
                error: Some("no answer".to_owned()),
                ..SshResult::default()
            }),
            Probe::Ike => Self::Ike(IkeReport {
                host: host.to_owned(),
                port,
                address: None,
                answered: false,
                chosen: Vec::new(),
                signature_hashes: Vec::new(),
                intermediate: false,
                results: Vec::new(),
                errors: vec!["no answer".to_owned()],
            }),
            Probe::Mail => Self::Mail(Err("no answer".to_owned())),
            Probe::Oidc => Self::Oidc(OidcPosture {
                issuer: Some(host.to_owned()),
                discovery_url: None,
                discovery: None,
                jwks_uri: None,
                jwks_read: false,
                keys: Vec::new(),
                errors: vec!["no answer".to_owned()],
            }),
            Probe::Saml => Self::Saml(SamlPosture {
                url: host.to_owned(),
                metadata: None,
                errors: vec!["no answer".to_owned()],
            }),
        }
    }

    /// Whether the endpoint spoke the protocol at all. An agent sends only
    /// results that did; a port that is closed or speaks something else says
    /// nothing about cryptography there.
    pub fn answered(&self) -> bool {
        match self {
            Self::Tls(legs) => legs.iter().any(TlsReport::reachable),
            Self::Ssh(r) => r.server.is_some(),
            Self::Ike(r) => r.answered,
            Self::Mail(r) => r.is_ok(),
            Self::Oidc(p) => p.assessed(),
            Self::Saml(p) => p.metadata.is_some(),
        }
    }

    pub fn findings(&self) -> Vec<Finding> {
        match self {
            Self::Tls(legs) => legs_findings(legs),
            Self::Ssh(r) => r
                .server
                .as_ref()
                .map(|s| ssh_findings(s, &r.kex))
                .unwrap_or_default(),
            Self::Ike(r) => ike_findings(r),
            Self::Mail(r) => r.as_ref().map(mail_findings).unwrap_or_default(),
            Self::Oidc(p) => oidc_findings(p, unix_now()),
            Self::Saml(p) => p
                .metadata
                .as_ref()
                .map(|m| saml_findings(m, unix_now()))
                .unwrap_or_default(),
        }
    }

    /// Whether this is what `probe` produces. A report read back from an agent
    /// must match the probe the server expects for that endpoint.
    pub const fn is_from(&self, probe: Probe) -> bool {
        matches!(
            (self, probe),
            (Self::Tls(_), Probe::Tls(_)) | (Self::Ssh(_), Probe::Ssh) | (Self::Ike(_), Probe::Ike)
        )
    }
}

/// Seconds since 1970, for certificate and metadata expiry.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocols_round_trip() {
        for (name, probe) in PROTOCOLS {
            assert_eq!(Probe::of(name), Some(probe));
            assert_eq!(probe.protocol(), name);
        }
        assert_eq!(Probe::of("telnet"), None);
    }

    #[test]
    fn ports_pick_their_protocol() {
        assert_eq!(Probe::for_port(22), Probe::Ssh);
        assert_eq!(Probe::for_port(500), Probe::Ike);
        assert_eq!(Probe::for_port(389), Probe::Tls(Some(Starttls::Ldap)));
        assert_eq!(Probe::for_port(3389), Probe::Tls(Some(Starttls::Rdp)));
        assert_eq!(Probe::for_port(443), Probe::Tls(None));
        assert_eq!(Probe::for_port(8443), Probe::Tls(None));
        // Port 25 is a mail server's STARTTLS, not the domain's mail posture.
        assert_eq!(Probe::for_port(25), Probe::Tls(Some(Starttls::Smtp)));
        // Identity metadata is named by URL, never picked by port.
        assert_eq!(Probe::for_port(443), Probe::Tls(None));
        assert!(Probe::Oidc.is_url() && Probe::Saml.is_url() && !Probe::Mail.is_url());
    }

    #[test]
    fn reports_read_back() {
        let r = Report::Ssh(SshResult::default());
        let text = serde_json::to_string(&r).unwrap_or_default();
        assert!(matches!(
            serde_json::from_str::<Report>(&text),
            Ok(Report::Ssh(_))
        ));
        assert!(serde_json::from_str::<Report>(r#"{"mail":{}}"#).is_err());
    }
}
