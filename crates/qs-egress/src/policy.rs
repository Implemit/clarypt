use std::net::IpAddr;
use std::time::Duration;

use ipnet::IpNet;

use crate::EgressError;
use crate::ip::{ForbiddenReason, classify};

/// Destination policy for one caller.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Ranges the customer listed for internal probing (agent LAN mode).
    /// Private and CGNAT addresses inside these ranges are allowed.
    /// Loopback, link-local and cloud metadata addresses are never allowed.
    pub allowed_internal: Vec<IpNet>,
    pub allow_plain_http: bool,
    pub max_redirects: usize,
    pub max_body_bytes: usize,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    /// Test servers bind to loopback. Never set outside unit tests.
    #[cfg(test)]
    pub(crate) test_allow: Vec<IpNet>,
}

impl Policy {
    /// Public internet only. Used by the hosted scanner fleet and all server-side fetches.
    pub fn internet() -> Self {
        Self {
            allowed_internal: Vec::new(),
            allow_plain_http: true,
            max_redirects: 5,
            max_body_bytes: 2 * 1024 * 1024,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(20),
            #[cfg(test)]
            test_allow: Vec::new(),
        }
    }

    /// Public internet plus the customer-listed internal ranges.
    pub fn lan(ranges: &[&str]) -> Result<Self, ipnet::AddrParseError> {
        let allowed_internal = ranges.iter().map(|r| r.parse()).collect::<Result<_, _>>()?;
        Ok(Self {
            allowed_internal,
            ..Self::internet()
        })
    }

    pub fn check(&self, ip: IpAddr) -> Result<(), EgressError> {
        let Some(reason) = classify(ip) else {
            return Ok(());
        };
        #[cfg(test)]
        if self.test_allow.iter().any(|n| n.contains(&ip)) {
            return Ok(());
        }
        let listable = matches!(
            reason,
            ForbiddenReason::Private | ForbiddenReason::SharedAddressSpace
        );
        if listable && self.allowed_internal.iter().any(|n| n.contains(&ip)) {
            return Ok(());
        }
        Err(EgressError::Forbidden { addr: ip, reason })
    }
}
