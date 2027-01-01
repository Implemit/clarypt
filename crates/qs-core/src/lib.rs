//! Core model shared by every Clarypt engine and service.
//!
//! The types here encode the correctness rules in `docs/principles.md`:
//! evidence is graded rather than boolean, findings close only on a
//! comparable successful retest, and anything the scanner cannot test is
//! reported as untested, never as a pass.

pub mod agent;
pub mod agent_file;
pub mod algorithm;
pub mod cyclonedx;
pub mod digest;
pub mod evidence;
pub mod finding;
pub mod framework;
pub mod key_class;
pub mod pci;
pub mod policy;
pub mod score;
pub mod ssh;
pub mod suite;
pub mod tls;

pub use algorithm::{Algorithm, Primitive, QuantumStatus};
pub use evidence::{Coverage, EvidenceState, Leg, Provenance};
pub use finding::{
    CoverageState, FindingClass, FindingStatus, ProbeRef, RetestDecision, RetestOutcome, Severity,
    decide_retest,
};
pub use score::{
    Assessed, CategoryScore, Confidence, Grade, ScoreCategory, Scorecard, ScoredFinding, score,
    score_assessed,
};
pub use suite::{Auth, Cipher, CipherSuite, Kex, Mac};
pub use tls::{NamedGroup, TlsVersion};

/// A name from one of the built-in tables. Fields of this type are written out
/// as text and read back through their table, never borrowed from the input.
/// (Serde treats a field written as `&'static str` as borrowed from what it reads.)
pub type TableName = &'static str;

/// Priority tier for "Harvest Now, Decrypt Later" (Mosca's Theorem) risk
/// based on data sensitivity and secrecy retention horizon.
pub fn hndl_priority(sensitivity: Option<&str>, retention_years: Option<i16>) -> Option<&'static str> {
    let years = retention_years.unwrap_or(0);
    match sensitivity {
        Some("critical") => Some("urgent"),
        Some("high") if years >= 10 => Some("urgent"),
        Some("high") => Some("elevated"),
        Some("moderate") if years >= 10 => Some("elevated"),
        Some(_) => Some("standard"),
        None if retention_years.is_some() => Some("standard"),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::hndl_priority;

    #[test]
    fn hndl_priority_ranks_sensitivity_and_retention() {
        assert_eq!(hndl_priority(None, None), None);
        assert_eq!(hndl_priority(Some("low"), Some(1)), Some("standard"));
        assert_eq!(hndl_priority(None, Some(20)), Some("standard"));
        assert_eq!(hndl_priority(Some("moderate"), Some(5)), Some("standard"));
        assert_eq!(hndl_priority(Some("moderate"), Some(10)), Some("elevated"));
        assert_eq!(hndl_priority(Some("high"), Some(5)), Some("elevated"));
        assert_eq!(hndl_priority(Some("high"), None), Some("elevated"));
        assert_eq!(hndl_priority(Some("high"), Some(10)), Some("urgent"));
        assert_eq!(hndl_priority(Some("critical"), None), Some("urgent"));
        assert_eq!(hndl_priority(Some("critical"), Some(1)), Some("urgent"));
    }
}
