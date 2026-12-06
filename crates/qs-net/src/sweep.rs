//! What an agent may probe inside its own network: the addresses, ranges and
//! names a customer listed, and the ports to try on each.
//!
//! The server checks a list with [`Scope::parse`] when it is saved and again
//! for every result an agent sends; the agent expands it with
//! [`Scope::endpoints`] and probes through [`Scope::policy`], which reaches the
//! listed internal ranges and nothing on the internet.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use clarypt_egress::{ForbiddenReason, Policy, classify, connect_tcp};
use ipnet::IpNet;

use crate::probe::Probe;

pub const MAX_TARGETS: usize = 64;
pub const MAX_PORTS: usize = 16;
pub const MAX_ADDRESSES: u64 = 4096;
/// The widest ranges: 1,024 IPv4 or 256 IPv6 addresses.
const MIN_PREFIX_V4: u8 = 22;
const MIN_PREFIX_V6: u8 = 120;
/// Where a listed name may point.
const INTERNAL: [&str; 5] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    Net(IpNet),
    Name(String),
}

/// A checked list of targets and ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    targets: BTreeSet<Target>,
    ports: BTreeSet<u16>,
}

/// Why a list cannot be used, in words for the person who wrote it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeError {
    #[error("{0} is not an address, range or name.")]
    NotATarget(String),
    #[error("{0} is not an internal address. List internal addresses only.")]
    NotInternal(String),
    #[error("{0} is too wide. Use /22 or narrower for IPv4 and /120 or narrower for IPv6.")]
    TooWide(String),
    #[error("List at least one address, range or name.")]
    NoTargets,
    #[error("List at most 64 addresses, ranges or names.")]
    TooManyTargets,
    #[error("Together these hold more than 4,096 addresses.")]
    TooManyAddresses,
    #[error("List at least one port.")]
    NoPorts,
    #[error("Ports go from 1 to 65535.")]
    BadPort,
    #[error("List at most 16 ports.")]
    TooManyPorts,
}

impl ScopeError {
    /// The form field the problem belongs to.
    pub const fn field(&self) -> &'static str {
        match self {
            Self::NoPorts | Self::BadPort | Self::TooManyPorts => "ports",
            _ => "targets",
        }
    }
}

/// Private and shared (CGNAT) addresses can be listed; nothing else can.
fn internal(ip: IpAddr) -> bool {
    matches!(
        classify(ip),
        Some(ForbiddenReason::Private | ForbiddenReason::SharedAddressSpace)
    )
}

fn name(raw: &str) -> Option<String> {
    let n = raw.trim_end_matches('.').to_ascii_lowercase();
    let label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let ok = !n.is_empty()
        && n.len() <= 253
        && n.split('.').all(label)
        && n.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        // All digits and dots would be read as an address.
        && !n.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    ok.then_some(n)
}

fn target(raw: &str) -> Result<Target, ScopeError> {
    let t = raw.trim();
    if let Ok(ip) = t.parse::<IpAddr>() {
        return if internal(ip) {
            Ok(Target::Net(IpNet::from(ip)))
        } else {
            Err(ScopeError::NotInternal(t.to_owned()))
        };
    }
    if let Ok(net) = t.parse::<IpNet>() {
        let net = net.trunc();
        let min = match net {
            IpNet::V4(_) => MIN_PREFIX_V4,
            IpNet::V6(_) => MIN_PREFIX_V6,
        };
        if net.prefix_len() < min {
            return Err(ScopeError::TooWide(t.to_owned()));
        }
        return if internal(net.network()) && internal(net.broadcast()) {
            Ok(Target::Net(net))
        } else {
            Err(ScopeError::NotInternal(t.to_owned()))
        };
    }
    name(t)
        .map(Target::Name)
        .ok_or_else(|| ScopeError::NotATarget(t.to_owned()))
}

fn size(t: &Target) -> u64 {
    match t {
        Target::Net(n) => 1u64 << (u32::from(n.max_prefix_len() - n.prefix_len())).min(63),
        Target::Name(_) => 1,
    }
}

impl Scope {
    pub fn parse<S: AsRef<str>>(targets: &[S], ports: &[u16]) -> Result<Self, ScopeError> {
        let targets: BTreeSet<Target> = targets
            .iter()
            .map(AsRef::as_ref)
            .filter(|t| !t.trim().is_empty())
            .map(target)
            .collect::<Result<_, _>>()?;
        if targets.is_empty() {
            return Err(ScopeError::NoTargets);
        }
        if targets.len() > MAX_TARGETS {
            return Err(ScopeError::TooManyTargets);
        }
        if targets.iter().map(size).sum::<u64>() > MAX_ADDRESSES {
            return Err(ScopeError::TooManyAddresses);
        }
        if ports.contains(&0) {
            return Err(ScopeError::BadPort);
        }
        let ports: BTreeSet<u16> = ports.iter().copied().collect();
        if ports.is_empty() {
            return Err(ScopeError::NoPorts);
        }
        if ports.len() > MAX_PORTS {
            return Err(ScopeError::TooManyPorts);
        }
        Ok(Self { targets, ports })
    }

    /// The targets as they are stored: ranges in short form, names in lower case.
    pub fn targets(&self) -> Vec<String> {
        self.targets
            .iter()
            .map(|t| match t {
                Target::Net(n) if n.prefix_len() == n.max_prefix_len() => n.addr().to_string(),
                Target::Net(n) => n.to_string(),
                Target::Name(s) => s.clone(),
            })
            .collect()
    }

    pub fn ports(&self) -> Vec<u16> {
        self.ports.iter().copied().collect()
    }

    /// Every host and port to try. A range gives its usable addresses.
    pub fn endpoints(&self) -> Vec<(String, u16)> {
        let mut hosts = Vec::new();
        for t in &self.targets {
            match t {
                Target::Net(n) if n.prefix_len() == n.max_prefix_len() => hosts.push(n.addr().to_string()),
                Target::Net(n) => hosts.extend(n.hosts().map(|ip| ip.to_string())),
                Target::Name(s) => hosts.push(s.clone()),
            }
        }
        hosts
            .iter()
            .flat_map(|h| self.ports.iter().map(move |p| (h.clone(), *p)))
            .collect()
    }

    /// Whether a host and port are on the list. `host` is an address or a name.
    pub fn covers(&self, host: &str, port: u16) -> bool {
        if !self.ports.contains(&port) {
            return false;
        }
        match host.parse::<IpAddr>() {
            Ok(ip) => self
                .targets
                .iter()
                .any(|t| matches!(t, Target::Net(n) if n.contains(&ip))),
            Err(_) => name(host).is_some_and(|n| self.targets.contains(&Target::Name(n))),
        }
    }

    /// The listed ranges and nothing on the internet. A listed name may point
    /// at any internal address.
    pub fn policy(&self) -> Result<Policy, ipnet::AddrParseError> {
        let mut ranges: Vec<String> = self
            .targets
            .iter()
            .filter_map(|t| match t {
                Target::Net(n) => Some(n.to_string()),
                Target::Name(_) => None,
            })
            .collect();
        if self.targets.iter().any(|t| matches!(t, Target::Name(_))) {
            ranges.extend(INTERNAL.iter().map(|r| (*r).to_owned()));
        }
        let ranges: Vec<&str> = ranges.iter().map(String::as_str).collect();
        Policy::internal(&ranges)
    }
}

/// Whether anything answers on a TCP port, so a sweep spends a full probe only
/// on endpoints that are there. UDP probes (IKE) always run.
pub async fn answers(policy: &Policy, host: &str, port: u16) -> bool {
    if Probe::for_port(port) == Probe::Ike {
        return true;
    }
    connect_tcp(policy, host, port, Duration::from_millis(1500))
        .await
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(targets: &[&str], ports: &[u16]) -> Result<Scope, ScopeError> {
        Scope::parse(targets, ports)
    }

    #[test]
    fn internal_targets_only() {
        let s = scope(
            &["10.1.2.3", "192.168.1.0/30", "NAS.corp.", "printer"],
            &[443, 22, 443],
        );
        let Ok(s) = s else { panic!("{s:?}") };
        assert_eq!(s.targets(), ["10.1.2.3", "192.168.1.0/30", "nas.corp", "printer"]);
        assert_eq!(s.ports(), [22, 443]);
        // A /30 gives its two usable addresses.
        assert_eq!(s.endpoints().len(), (1 + 2 + 2) * 2);
        assert!(s.covers("192.168.1.2", 22));
        assert!(s.covers("nas.corp", 443));
        assert!(!s.covers("192.168.1.9", 22));
        assert!(!s.covers("10.1.2.3", 8443));
        assert!(!s.covers("other.corp", 443));

        for (bad, want) in [
            ("8.8.8.8", ScopeError::NotInternal("8.8.8.8".into())),
            ("172.0.0.0/22", ScopeError::NotInternal("172.0.0.0/22".into())),
            ("10.0.0.0/16", ScopeError::TooWide("10.0.0.0/16".into())),
            ("127.0.0.1", ScopeError::NotInternal("127.0.0.1".into())),
            (
                "169.254.169.254",
                ScopeError::NotInternal("169.254.169.254".into()),
            ),
            ("http://x", ScopeError::NotATarget("http://x".into())),
            ("1.2.3", ScopeError::NotATarget("1.2.3".into())),
        ] {
            assert_eq!(scope(&[bad], &[443]), Err(want), "{bad}");
        }
        assert_eq!(scope(&[], &[443]), Err(ScopeError::NoTargets));
        assert_eq!(scope(&["10.0.0.1"], &[]), Err(ScopeError::NoPorts));
        assert_eq!(scope(&["10.0.0.1"], &[0]), Err(ScopeError::BadPort));
        let wide: Vec<String> = (0..5).map(|i| format!("10.{i}.0.0/22")).collect();
        assert_eq!(Scope::parse(&wide, &[443]), Err(ScopeError::TooManyAddresses));
    }

    #[test]
    fn the_policy_reaches_the_list_and_not_the_internet() {
        let Ok(s) = scope(&["192.168.5.0/24"], &[443]) else {
            panic!()
        };
        let Ok(p) = s.policy() else { panic!() };
        assert!(
            p.check("192.168.5.7".parse().unwrap_or(IpAddr::from([0; 4])))
                .is_ok()
        );
        assert!(
            p.check("192.168.6.7".parse().unwrap_or(IpAddr::from([0; 4])))
                .is_err()
        );
        assert!(
            p.check("1.1.1.1".parse().unwrap_or(IpAddr::from([0; 4])))
                .is_err()
        );
        let Ok(s) = scope(&["nas"], &[443]) else { panic!() };
        let Ok(p) = s.policy() else { panic!() };
        assert!(
            p.check("10.9.9.9".parse().unwrap_or(IpAddr::from([0; 4])))
                .is_ok()
        );
        assert!(
            p.check("1.1.1.1".parse().unwrap_or(IpAddr::from([0; 4])))
                .is_err()
        );
    }
}
