//! Findings and the retest rule: a finding closes only on a comparable successful retest.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingClass {
    /// A fix exists and the customer controls it.
    FixNow,
    /// No fix exists yet in the ecosystem. Tracked, scored separately as blocked exposure.
    EcosystemBlocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    /// Closed by a comparable successful retest.
    Resolved,
    /// Covered by an approved, unexpired exception.
    Excepted,
}

/// Whether the asset could be assessed on the last attempt. Kept apart from
/// `FindingStatus` so lost coverage never looks like a fix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    Assessed,
    Unreachable,
    AccessDenied,
    OutOfScope,
    Retired,
    ScannerUnsupported,
}

/// Identifies what a probe tested, so two runs can be compared.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProbeRef {
    pub asset_id: String,
    /// Control under test, e.g. `tls.kex.pq-hybrid`.
    pub control: String,
    /// Probe profile id and version, e.g. `modern-2026@3`.
    pub profile: String,
}

impl ProbeRef {
    pub fn comparable_with(&self, other: &Self) -> bool {
        self == other
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetestOutcome {
    /// Positive evidence of the fixed state.
    Fixed,
    StillPresent,
    Unreachable,
    AccessDenied,
    OutOfScope,
    Retired,
    ScannerUnsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetestDecision {
    pub status: FindingStatus,
    pub coverage: CoverageState,
    /// The retest used a different asset, control or profile and was ignored for closure.
    pub not_comparable: bool,
}

/// Apply a retest to a finding.
///
/// Only `Fixed` on a comparable probe closes a finding. Every other outcome keeps the
/// current status and records why coverage changed.
pub fn decide_retest(
    current: FindingStatus,
    original: &ProbeRef,
    retest: &ProbeRef,
    outcome: RetestOutcome,
) -> RetestDecision {
    let comparable = original.comparable_with(retest);
    let coverage = match outcome {
        RetestOutcome::Fixed | RetestOutcome::StillPresent => CoverageState::Assessed,
        RetestOutcome::Unreachable => CoverageState::Unreachable,
        RetestOutcome::AccessDenied => CoverageState::AccessDenied,
        RetestOutcome::OutOfScope => CoverageState::OutOfScope,
        RetestOutcome::Retired => CoverageState::Retired,
        RetestOutcome::ScannerUnsupported => CoverageState::ScannerUnsupported,
    };

    if !comparable {
        return RetestDecision {
            status: current,
            coverage,
            not_comparable: true,
        };
    }

    let status = match outcome {
        RetestOutcome::Fixed => FindingStatus::Resolved,
        // A regression reopens a resolved finding. An exception stays in force.
        RetestOutcome::StillPresent => match current {
            FindingStatus::Excepted => FindingStatus::Excepted,
            FindingStatus::Open | FindingStatus::Resolved => FindingStatus::Open,
        },
        _ => current,
    };

    RetestDecision {
        status,
        coverage,
        not_comparable: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(asset: &str) -> ProbeRef {
        ProbeRef {
            asset_id: asset.into(),
            control: "tls.kex.pq-hybrid".into(),
            profile: "modern-2026@1".into(),
        }
    }

    #[test]
    fn comparable_fix_resolves() {
        let d = decide_retest(
            FindingStatus::Open,
            &probe("a"),
            &probe("a"),
            RetestOutcome::Fixed,
        );
        assert_eq!(d.status, FindingStatus::Resolved);
        assert_eq!(d.coverage, CoverageState::Assessed);
    }

    #[test]
    fn lost_coverage_never_resolves() {
        for outcome in [
            RetestOutcome::Unreachable,
            RetestOutcome::AccessDenied,
            RetestOutcome::OutOfScope,
            RetestOutcome::Retired,
            RetestOutcome::ScannerUnsupported,
        ] {
            let d = decide_retest(FindingStatus::Open, &probe("a"), &probe("a"), outcome);
            assert_eq!(d.status, FindingStatus::Open, "{outcome:?}");
            assert_ne!(d.coverage, CoverageState::Assessed, "{outcome:?}");
        }
    }

    #[test]
    fn non_comparable_fix_is_ignored() {
        let mut other = probe("a");
        other.profile = "pq-only@1".into();
        let d = decide_retest(FindingStatus::Open, &probe("a"), &other, RetestOutcome::Fixed);
        assert_eq!(d.status, FindingStatus::Open);
        assert!(d.not_comparable);
    }

    #[test]
    fn regression_reopens() {
        let d = decide_retest(
            FindingStatus::Resolved,
            &probe("a"),
            &probe("a"),
            RetestOutcome::StillPresent,
        );
        assert_eq!(d.status, FindingStatus::Open);
    }

    #[test]
    fn exception_survives_still_present() {
        let d = decide_retest(
            FindingStatus::Excepted,
            &probe("a"),
            &probe("a"),
            RetestOutcome::StillPresent,
        );
        assert_eq!(d.status, FindingStatus::Excepted);
    }
}
