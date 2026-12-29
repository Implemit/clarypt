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
    /// Loopback addresses need [`Policy::typed_here`]. Link-local and cloud metadata addresses are
    /// never allowed.
    pub allowed_internal: Vec<IpNet>,
    /// Public addresses are allowed. False only for an agent's internal probing,
    /// which may reach the listed ranges and nothing else.
    pub public: bool,
    pub allow_plain_http: bool,
    pub max_redirects: usize,
    pub max_body_bytes: usize,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    /// Private addresses and this computer's own are allowed. Set only by [`Policy::typed_here`].
    pub(crate) typed_here: bool,
    /// Test servers bind to loopback. Never set outside tests: only unit tests
    /// and builds with the `test-loopback` feature (dev-dependencies) have it.
    #[cfg(any(test, feature = "test-loopback"))]
    pub(crate) test_allow: Vec<IpNet>,
}

impl Policy {
    /// Public internet only. Used by the hosted scanner fleet and all server-side fetches.
    pub fn internet() -> Self {
        Self {
            allowed_internal: Vec::new(),
            public: true,
            allow_plain_http: true,
            max_redirects: 5,
            max_body_bytes: 2 * 1024 * 1024,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(20),
            typed_here: false,
            #[cfg(any(test, feature = "test-loopback"))]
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

    /// The listed internal ranges and nothing else: no public address. An agent
    /// probing its own network uses this, so a listed name that resolves to the
    /// internet is refused.
    pub fn internal(ranges: &[&str]) -> Result<Self, ipnet::AddrParseError> {
        Ok(Self {
            public: false,
            ..Self::lan(ranges)?
        })
    }

    /// For a system that a person at this computer told an agent to read: any public or private
    /// address, and this computer itself, where a database often runs. Encrypted requests only, and
    /// no redirects. Never for an address that a server or a customer of the hosted app chose.
    pub fn typed_here() -> Self {
        Self {
            typed_here: true,
            allow_plain_http: false,
            max_redirects: 0,
            connect_timeout: Duration::from_secs(15),
            request_timeout: Duration::from_secs(60),
            ..Self::internet()
        }
    }

    /// Let a test reach a mock server on 127.0.0.1 over plain HTTP. Only in
    /// builds with the `test-loopback` feature, which only dev-dependencies
    /// turn on: release builds cannot call it.
    #[cfg(feature = "test-loopback")]
    pub fn allow_test_loopback(&mut self) {
        if let Ok(net) = "127.0.0.1/32".parse() {
            self.test_allow.push(net);
        }
        self.allow_plain_http = true;
    }

    pub fn check(&self, ip: IpAddr) -> Result<(), EgressError> {
        let Some(reason) = classify(ip) else {
            if self.public {
                return Ok(());
            }
            return Err(EgressError::Forbidden {
                addr: ip,
                reason: ForbiddenReason::Public,
            });
        };
        #[cfg(any(test, feature = "test-loopback"))]
        if self.test_allow.iter().any(|n| n.contains(&ip)) {
            return Ok(());
        }
        let listable = matches!(
            reason,
            ForbiddenReason::Private | ForbiddenReason::SharedAddressSpace
        );
        if self.typed_here && (listable || reason == ForbiddenReason::Loopback) {
            return Ok(());
        }
        if listable && self.allowed_internal.iter().any(|n| n.contains(&ip)) {
            return Ok(());
        }
        Err(EgressError::Forbidden { addr: ip, reason })
    }
}
