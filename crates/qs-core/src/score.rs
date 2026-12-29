//! Readiness scores.
//!
//! Three scores, never blended into one: current weaknesses, future confidentiality
//! (harvest now, decrypt later) and authenticity (certificates and signing keys).
//! Each score uses open fix-now findings only. Ecosystem-blocked findings are counted
//! apart as blocked exposure. Every score carries the coverage it rests on, and low
//! coverage caps the grade, so one fixed endpoint cannot make an organisation look ready.
//! An asset with no post-quantum key exchange at all scores F on future
//! confidentiality, however few other findings it has: everything it carries today can
//! be recorded and decrypted later.

use serde::{Deserialize, Serialize};

use crate::finding::{FindingClass, Severity};

/// Bump when the weights or caps change, so stored reports can say which rules they used.
pub const SCORE_POLICY_VERSION: &str = "score-2026-12-3";

/// Controls meaning an asset offers no post-quantum key exchange at all.
const NO_PQ_KEX: [&str; 3] = ["tls.kex.no-pq", "ssh.kex.no-pq", "ike.kex.no-pq"];

/// The most points an asset without post-quantum key exchange can keep on future
/// confidentiality: the top of grade F.
const NO_PQ_KEX_MAX_POINTS: u32 = 49;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoreCategory {
    /// Legacy protocols, broken ciphers and hashes, small keys.
    Current,
    /// Key exchange that a future quantum computer could break.
    FutureConfidentiality,
    /// Certificates, host keys and signatures.
    Authenticity,
}

impl ScoreCategory {
    pub const ALL: [Self; 3] = [Self::Current, Self::FutureConfidentiality, Self::Authenticity];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::FutureConfidentiality => "future_confidentiality",
            Self::Authenticity => "authenticity",
        }
    }

    /// The score a finding control counts towards.
    pub fn of_control(control: &str) -> Self {
        if control.starts_with("tls.kex.no-pq")
            || control.starts_with("tls.kex.draft-only")
            || control.starts_with("tls.kex.pq-unconfirmed")
            || control.starts_with("ssh.kex.no-pq")
            || control.starts_with("ssh.kex.pq-unconfirmed")
            || control.starts_with("ike.kex.no-pq")
            || control.starts_with("ike.kex.pq-not-preferred")
            || control.ends_with(".no-pq")
            || control == "aws.kms.encryption-quantum-vulnerable"
            || control == "gcp.kms.encryption-quantum-vulnerable"
            || control == "vault.transit.quantum-vulnerable-key"
            || control == "binary.crypto.no-pq-library"
            || control.starts_with("azure.keyvault.")
            || control.starts_with("code.kex.")
            || control.starts_with("code.library.")
            || control == "iac.key.quantum-vulnerable"
        {
            Self::FutureConfidentiality
        } else if control.starts_with("tls.cert.")
            || control.starts_with("ssh.hostkey.")
            || control.starts_with("host.cert.")
            || control.starts_with("host.key.")
            || control.starts_with("host.ssh.")
            || control.starts_with("aws.acm.")
            || control.starts_with("aws.iam-cert.")
            || control == "aws.kms.signing-quantum-vulnerable"
            || control.starts_with("gcp.cert.")
            || control == "gcp.kms.signing-quantum-vulnerable"
            || control.starts_with("entra.certificate.")
            || control.starts_with("code.signature.")
            || control == "k8s.cert-manager.weak-key"
            || control.starts_with("vault.pki.")
            || control.starts_with("sectigo.cert.")
            || control.starts_with("adcs.")
            || control.starts_with("mtls.client.")
            || control == "cloudflare.cert.quantum-vulnerable"
            || control == "binary.crypto.embedded-key"
        {
            Self::Authenticity
        } else {
            Self::Current
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Grade {
    A,
    B,
    C,
    D,
    F,
}

impl Grade {
    fn from_points(points: u32) -> Self {
        match points {
            90.. => Self::A,
            80..=89 => Self::B,
            65..=79 => Self::C,
            50..=64 => Self::D,
            _ => Self::F,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
    /// Nothing was assessed. No grade is given.
    None,
}

/// An open finding as the scorer sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScoredFinding<'a> {
    pub asset: &'a str,
    pub control: &'a str,
    pub class: FindingClass,
    pub severity: Severity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryScore {
    pub category: ScoreCategory,
    /// 0 to 100. `None` when nothing was assessed.
    pub points: Option<u32>,
    pub grade: Option<Grade>,
    /// The grade before the coverage cap, when the cap lowered it.
    pub uncapped_grade: Option<Grade>,
    pub open_fix_now: u32,
    /// Points of the worst assessed asset.
    pub worst_asset_points: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scorecard {
    pub policy_version: &'static str,
    pub categories: Vec<CategoryScore>,
    /// Assets assessed on their latest scan.
    pub assessed_assets: u32,
    /// Confirmed assets in scope.
    pub scoped_assets: u32,
    /// Percent of scoped assets assessed, rounded down.
    pub coverage_percent: u32,
    pub confidence: Confidence,
    /// Open ecosystem-blocked findings, shown apart from the scores.
    pub blocked_exposure: u32,
}

const fn weight(s: Severity) -> u32 {
    match s {
        Severity::Critical => 40,
        Severity::High => 20,
        Severity::Medium => 8,
        Severity::Low => 3,
        Severity::Info => 0,
    }
}

/// The highest grade allowed at a coverage level.
const fn coverage_cap(coverage_percent: u32) -> Grade {
    match coverage_percent {
        90.. => Grade::A,
        75..=89 => Grade::B,
        50..=74 => Grade::C,
        _ => Grade::D,
    }
}

const fn confidence(coverage_percent: u32, assessed: u32) -> Confidence {
    if assessed == 0 {
        Confidence::None
    } else if coverage_percent >= 90 {
        Confidence::High
    } else if coverage_percent >= 50 {
        Confidence::Medium
    } else {
        Confidence::Low
    }
}

/// An assessed asset and the score categories its checks cover. A domain's mail
/// posture, for one, says nothing about key exchange or certificates.
#[derive(Debug, Clone, Copy)]
pub struct Assessed<'a> {
    pub asset: &'a str,
    pub categories: &'a [ScoreCategory],
}

/// Score an organisation whose assessed assets each cover every category.
pub fn score(assessed: &[&str], scoped_assets: u32, findings: &[ScoredFinding<'_>]) -> Scorecard {
    let assessed: Vec<Assessed<'_>> = assessed
        .iter()
        .map(|asset| Assessed {
            asset,
            categories: &ScoreCategory::ALL,
        })
        .collect();
    score_assessed(&assessed, scoped_assets, findings)
}

/// Score an organisation.
///
/// `assessed` lists the assets whose latest scan assessed them, with the categories
/// that scan covers. Each asset starts at 100 points per category it covers and loses
/// points for each open fix-now finding. A category's score is the mean over the
/// assessed assets that cover it; with none, the category is not assessed. Findings on
/// assets not in `assessed` are ignored for scoring, because their evidence is stale.
pub fn score_assessed(
    assessed: &[Assessed<'_>],
    scoped_assets: u32,
    findings: &[ScoredFinding<'_>],
) -> Scorecard {
    let assessed_n = u32::try_from(assessed.len()).unwrap_or(u32::MAX);
    let coverage_percent = (assessed_n.min(scoped_assets).saturating_mul(100))
        .checked_div(scoped_assets)
        .unwrap_or(0);
    let blocked_exposure = u32::try_from(
        findings
            .iter()
            .filter(|f| f.class == FindingClass::EcosystemBlocked)
            .count(),
    )
    .unwrap_or(u32::MAX);

    let categories = ScoreCategory::ALL
        .iter()
        .map(|&category| {
            let covering: Vec<&str> = assessed
                .iter()
                .filter(|a| a.categories.contains(&category))
                .map(|a| a.asset)
                .collect();
            let relevant: Vec<&ScoredFinding<'_>> = findings
                .iter()
                .filter(|f| {
                    f.class == FindingClass::FixNow && ScoreCategory::of_control(f.control) == category
                })
                .filter(|f| covering.contains(&f.asset))
                .collect();
            let open_fix_now = u32::try_from(relevant.len()).unwrap_or(u32::MAX);
            if covering.is_empty() {
                return CategoryScore {
                    category,
                    points: None,
                    grade: None,
                    uncapped_grade: None,
                    open_fix_now,
                    worst_asset_points: None,
                };
            }
            let per_asset: Vec<u32> = covering
                .iter()
                .map(|asset| {
                    let mine = || relevant.iter().filter(|f| f.asset == *asset);
                    let lost: u32 = mine().map(|f| weight(f.severity)).sum();
                    let points = 100u32.saturating_sub(lost);
                    let no_pq = category == ScoreCategory::FutureConfidentiality
                        && mine().any(|f| NO_PQ_KEX.iter().any(|c| f.control.starts_with(c)));
                    if no_pq {
                        points.min(NO_PQ_KEX_MAX_POINTS)
                    } else {
                        points
                    }
                })
                .collect();
            let total: u32 = per_asset.iter().sum();
            let points = total / u32::try_from(covering.len()).unwrap_or(u32::MAX).max(1);
            let uncapped = Grade::from_points(points);
            let cap = coverage_cap(coverage_percent);
            let grade = uncapped.max(cap);
            CategoryScore {
                category,
                points: Some(points),
                grade: Some(grade),
                uncapped_grade: (grade != uncapped).then_some(uncapped),
                open_fix_now,
                worst_asset_points: per_asset.iter().copied().min(),
            }
        })
        .collect();

    Scorecard {
        policy_version: SCORE_POLICY_VERSION,
        categories,
        assessed_assets: assessed_n,
        scoped_assets,
        coverage_percent,
        confidence: confidence(coverage_percent, assessed_n),
        blocked_exposure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f<'a>(asset: &'a str, control: &'a str, severity: Severity) -> ScoredFinding<'a> {
        ScoredFinding {
            asset,
            control,
            class: FindingClass::FixNow,
            severity,
        }
    }

    fn cat(card: &Scorecard, c: ScoreCategory) -> &CategoryScore {
        card.categories
            .iter()
            .find(|s| s.category == c)
            .unwrap_or_else(|| panic!("{c:?}"))
    }

    #[test]
    fn controls_map_to_categories() {
        assert_eq!(
            ScoreCategory::of_control("tls.kex.no-pq"),
            ScoreCategory::FutureConfidentiality
        );
        assert_eq!(
            ScoreCategory::of_control("ssh.kex.no-pq"),
            ScoreCategory::FutureConfidentiality
        );
        assert_eq!(
            ScoreCategory::of_control("tls.cert.weak-key"),
            ScoreCategory::Authenticity
        );
        assert_eq!(
            ScoreCategory::of_control("ssh.hostkey.dsa"),
            ScoreCategory::Authenticity
        );
        assert_eq!(
            ScoreCategory::of_control("tls.version.deprecated"),
            ScoreCategory::Current
        );
        assert_eq!(
            ScoreCategory::of_control("ssh.kex.broken"),
            ScoreCategory::Current
        );
        for c in ["ike.kex.no-pq", "ike.kex.pq-not-preferred"] {
            assert_eq!(ScoreCategory::of_control(c), ScoreCategory::FutureConfidentiality);
        }
        assert_eq!(
            ScoreCategory::of_control("ike.kex.weak-group"),
            ScoreCategory::Current
        );
    }

    #[test]
    fn assets_count_only_in_the_categories_they_cover() {
        let current = [ScoreCategory::Current];
        let assessed = [
            Assessed {
                asset: "host",
                categories: &ScoreCategory::ALL,
            },
            Assessed {
                asset: "domain",
                categories: &current,
            },
        ];
        let findings = [
            f("host", "tls.kex.no-pq", Severity::High),
            f("domain", "mail.tls.not-enforced", Severity::Medium),
        ];
        let card = score_assessed(&assessed, 2, &findings);
        let host_only = score(&["host"], 1, &findings[..1]);
        let future = |c: &Scorecard| c.categories[1].points;
        // The domain does not lift future confidentiality: same as the host alone.
        assert_eq!(future(&card), future(&host_only));
        // It does count for current weaknesses, with its own finding.
        assert!(card.categories[0].points < Some(100));
        assert_eq!(card.categories[0].open_fix_now, 1);
        // A category no assessed asset covers is not graded.
        let only_domain = score_assessed(&assessed[1..], 1, &[]);
        assert!(only_domain.categories[1].points.is_none());
        assert!(only_domain.categories[0].grade.is_some());
    }

    #[test]
    fn nothing_assessed_gives_no_grade() {
        let card = score(&[], 3, &[]);
        assert_eq!(card.confidence, Confidence::None);
        assert!(card.categories.iter().all(|c| c.grade.is_none()));
    }

    #[test]
    fn findings_lower_points_per_asset() {
        let findings = [
            f("a", "tls.kex.no-pq", Severity::High),
            f("a", "tls.version.deprecated", Severity::Medium),
            f("b", "tls.version.deprecated", Severity::Critical),
        ];
        let card = score(&["a", "b"], 2, &findings);
        assert_eq!(card.coverage_percent, 100);
        assert_eq!(card.confidence, Confidence::High);
        let current = cat(&card, ScoreCategory::Current);
        // a: 100 - 8 = 92, b: 100 - 40 = 60, mean 76.
        assert_eq!((current.points, current.grade), (Some(76), Some(Grade::C)));
        assert_eq!(current.worst_asset_points, Some(60));
        let future = cat(&card, ScoreCategory::FutureConfidentiality);
        // a has no post-quantum key exchange (capped at 49), b is clean: mean 74.
        assert_eq!(future.points, Some(74));
        assert_eq!(future.worst_asset_points, Some(49));
        assert_eq!(cat(&card, ScoreCategory::Authenticity).grade, Some(Grade::A));
    }

    #[test]
    fn low_coverage_caps_the_grade() {
        // One clean endpoint out of ten cannot score an A.
        let card = score(&["a"], 10, &[]);
        assert_eq!(card.coverage_percent, 10);
        assert_eq!(card.confidence, Confidence::Low);
        let c = cat(&card, ScoreCategory::Current);
        assert_eq!((c.grade, c.uncapped_grade), (Some(Grade::D), Some(Grade::A)));
    }

    #[test]
    fn blocked_findings_are_counted_apart() {
        let findings = [ScoredFinding {
            asset: "a",
            control: "tls.cert.quantum-vulnerable",
            class: FindingClass::EcosystemBlocked,
            severity: Severity::Info,
        }];
        let card = score(&["a"], 1, &findings);
        assert_eq!(card.blocked_exposure, 1);
        assert_eq!(cat(&card, ScoreCategory::Authenticity).points, Some(100));
    }

    #[test]
    fn no_post_quantum_key_exchange_is_an_f() {
        // One High alone would leave 80 points, a B. Without any post-quantum key
        // exchange the asset is an F on future confidentiality, whatever else it has.
        for control in ["tls.kex.no-pq", "ssh.kex.no-pq", "ike.kex.no-pq"] {
            let card = score(&["a"], 1, &[f("a", control, Severity::High)]);
            let future = cat(&card, ScoreCategory::FutureConfidentiality);
            assert_eq!(
                (future.points, future.grade),
                (Some(49), Some(Grade::F)),
                "{control}"
            );
            // The cap is for this score only.
            assert_eq!(cat(&card, ScoreCategory::Current).grade, Some(Grade::A));
        }
        // Post-quantum offered but not preferred, or not confirmed, is not capped.
        for control in ["ike.kex.pq-not-preferred", "tls.kex.pq-unconfirmed"] {
            let card = score(&["a"], 1, &[f("a", control, Severity::Medium)]);
            let future = cat(&card, ScoreCategory::FutureConfidentiality);
            assert_eq!(future.points, Some(92), "{control}");
        }
        // An excepted or ecosystem-blocked finding is not open fix-now work.
        let blocked = ScoredFinding {
            class: FindingClass::EcosystemBlocked,
            ..f("a", "ssh.kex.no-pq", Severity::High)
        };
        let card = score(&["a"], 1, &[blocked]);
        assert_eq!(cat(&card, ScoreCategory::FutureConfidentiality).points, Some(100));
    }

    #[test]
    fn stale_findings_do_not_score() {
        let findings = [f("gone", "tls.version.deprecated", Severity::Critical)];
        let card = score(&["a"], 2, &findings);
        assert_eq!(cat(&card, ScoreCategory::Current).points, Some(100));
    }
}
