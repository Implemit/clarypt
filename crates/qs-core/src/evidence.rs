//! Evidence grading, tested legs, provenance and coverage.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// How far a capability was demonstrated. Ordered: a later state implies the earlier ones.
///
/// A HelloRetryRequest naming a group is `Selected`, not proof of support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceState {
    /// The peer listed it (SSH KEXINIT, published metadata).
    Offered,
    /// The peer chose it (ServerHello, HelloRetryRequest).
    Selected,
    /// A full handshake finished using it.
    Completed,
    /// The handshake finished and the peer's identity was validated against a named trust store.
    Authenticated,
}

/// One tested path to a service. Results are never merged across legs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Leg {
    /// `tls`, `ssh`, `smtp-starttls`, `ldap-starttls`, `rdp`, `ikev2` and so on.
    pub protocol: String,
    /// SNI or hostname used. `None` for IP-only probes.
    pub hostname: Option<String>,
    pub ip: IpAddr,
    pub port: u16,
    /// Scanner region the probe ran from, e.g. `ap-southeast-2`.
    pub vantage: String,
    /// Published client profile id, e.g. `modern-2026`, `legacy-java8`, `pq-only`.
    pub client_profile: String,
}

impl Leg {
    pub const fn is_ipv6(&self) -> bool {
        self.ip.is_ipv6()
    }
}

/// How directly a code or inventory finding is tied to real use. Ordered weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    SourceReference,
    ResolvedDependency,
    BuiltArtifact,
    DeployedProvider,
    ObservedUse,
}

/// What share of the in-scope estate was assessed. Shown beside every score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Coverage {
    pub assessed: u32,
    pub in_scope: u32,
}

impl Coverage {
    /// Percentage in basis points (0..=10_000) to avoid float drift in stored scores.
    pub fn basis_points(self) -> u32 {
        if self.in_scope == 0 {
            return 0;
        }
        let assessed = self.assessed.min(self.in_scope);
        ((u64::from(assessed) * 10_000) / u64::from(self.in_scope)) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_is_ordered() {
        assert!(EvidenceState::Selected < EvidenceState::Completed);
        assert!(EvidenceState::Completed < EvidenceState::Authenticated);
    }

    #[test]
    fn coverage_handles_empty_and_overcount() {
        assert_eq!(
            Coverage {
                assessed: 0,
                in_scope: 0
            }
            .basis_points(),
            0
        );
        assert_eq!(
            Coverage {
                assessed: 1,
                in_scope: 4
            }
            .basis_points(),
            2_500
        );
        assert_eq!(
            Coverage {
                assessed: 9,
                in_scope: 4
            }
            .basis_points(),
            10_000
        );
    }
}
