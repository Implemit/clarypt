//! Core model shared by every QShift engine and service.
//!
//! The types here encode the correctness rules in `docs/principles.md`:
//! evidence is graded rather than boolean, findings close only on a
//! comparable successful retest, and anything the scanner cannot test is
//! reported as untested, never as a pass.

pub mod algorithm;
pub mod evidence;
pub mod finding;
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
