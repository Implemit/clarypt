//! Framework packs: when each framework an organisation follows wants a
//! finding fixed.
//!
//! Cryptography that is weak or broken today is due now under every
//! framework. Quantum-vulnerable key exchange and signatures are due by the
//! framework's own date. A framework with no date for them (PCI DSS) asks for
//! a yearly review of the cryptography in use instead. Controls that are not
//! a cryptography rule (mail transport policy, DNSSEC rollout) map to no framework.
//! Dates are the end of the year the framework names. NIST gives RSA and the
//! larger curves longer than smaller curves, so its date depends on the
//! algorithms a finding names. `docs/frameworks.md` lists the dates and their
//! sources.
//!
//! SOCI (Australia's Security of Critical Infrastructure Act 2018 and its risk
//! management program rules) sets no post-quantum date of its own. Findings are
//! mapped to SOCI risk program evidence based on ASD guidance, so SOCI takes the
//! ASD ISM dates.

use serde::Serialize;

use crate::key_class::{self, KeyClass};
use crate::score::ScoreCategory;

/// Changes whenever a date or rule below changes.
pub const PACK_VERSION: &str = "2026-12.6";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Framework {
    pub id: &'static str,
    /// The edition of the framework the dates come from.
    pub edition: &'static str,
    /// Last day to stop quantum-vulnerable key exchange.
    pub key_exchange_by: Option<&'static str>,
    /// Last day to stop quantum-vulnerable signatures and certificates.
    pub signatures_by: Option<&'static str>,
    /// Last day for RSA, finite-field Diffie-Hellman, P-384, P-521 and Ed448, when the
    /// framework gives them longer. The two dates above are then for smaller curves and
    /// for findings that do not name their algorithm.
    pub larger_by: Option<&'static str>,
}

/// The ASD ISM date, which SOCI follows too.
const ASD_ISM_BY: Option<&str> = Some("2030-12-31");

/// Same ids as `organizations.frameworks`.
pub const FRAMEWORKS: &[Framework] = &[
    // ASD ISM: stop traditional asymmetric cryptography by the end of 2030.
    Framework {
        id: "asd_ism",
        edition: "ISM, December 2024 and later",
        key_exchange_by: ASD_ISM_BY,
        signatures_by: ASD_ISM_BY,
        larger_by: None,
    },
    // NIST algorithm transition timelines, 30 December 2026, which replace the dates in IR 8547 and
    // SP 800-131A. Curves under 384 bits are deprecated already and disallowed after 2027. RSA and
    // larger curves are deprecated after 2028, with disallowing planned after 2032. The id is the
    // one organisations saved before the change.
    Framework {
        id: "nist_ir_8547",
        edition: "Algorithm transition timelines, December 2026",
        key_exchange_by: Some("2027-12-31"),
        signatures_by: Some("2027-12-31"),
        larger_by: Some("2028-12-31"),
    },
    // CNSA 2.0: web servers, cloud services and networking use CNSA 2.0 algorithms only by 2033.
    Framework {
        id: "cnsa_2",
        edition: "CNSA 2.0, September 2022",
        key_exchange_by: Some("2033-12-31"),
        signatures_by: Some("2033-12-31"),
        larger_by: None,
    },
    // NCSC: migration complete by 2035.
    Framework {
        id: "ncsc",
        edition: "PQC migration timelines, March 2025",
        key_exchange_by: Some("2035-12-31"),
        signatures_by: Some("2035-12-31"),
        larger_by: None,
    },
    // EU coordinated roadmap: high-risk systems by the end of 2030.
    Framework {
        id: "eu_pqc",
        edition: "Coordinated implementation roadmap, June 2025",
        key_exchange_by: Some("2030-12-31"),
        signatures_by: Some("2030-12-31"),
        larger_by: None,
    },
    // PCI DSS v4.0.1: strong cryptography now (4.2.1); review cipher suites and protocols yearly (12.3.3).
    // SOCI Act 2018 and the CIRMP Rules: no PQC date of its own, so the ASD ISM dates.
    Framework {
        id: "soci",
        edition: "SOCI Act 2018 and CIRMP Rules 2023",
        key_exchange_by: ASD_ISM_BY,
        signatures_by: ASD_ISM_BY,
        larger_by: None,
    },
    Framework {
        id: "pci_dss_4",
        edition: "PCI DSS v4.0.1, June 2024",
        key_exchange_by: None,
        signatures_by: None,
        larger_by: None,
    },
    // APRA CPS 234 (Australian financial regulation): asks for information security
    // controls that match the threats, with no post-quantum date. Quantum-vulnerable
    // findings go in the regular review; ASD ISM dates are guidance, not a CPS 234 rule.
    Framework {
        id: "apra_cps_234",
        edition: "APRA CPS 234, July 2019",
        key_exchange_by: None,
        signatures_by: None,
        larger_by: None,
    },
    // DORA (EU financial sector digital resilience): requires a cryptography policy
    // kept up to date with cryptanalysis, with no post-quantum date. The EU
    // roadmap's 2030 milestone is guidance, not a DORA rule.
    Framework {
        id: "dora",
        edition: "Regulation (EU) 2022/2554",
        key_exchange_by: None,
        signatures_by: None,
        larger_by: None,
    },
    // ISO/IEC 27001:2022 Annex A.8.24: policy for use of cryptography, periodic review.
    Framework {
        id: "iso_27001",
        edition: "ISO/IEC 27001:2022, Annex A.8.24",
        key_exchange_by: None,
        signatures_by: None,
        larger_by: None,
    },
    // SOC 2 Trust Services Criteria: logical access & data transmission encryption review.
    Framework {
        id: "soc_2",
        edition: "AICPA Trust Services Criteria (CC6.1, CC6.7)",
        key_exchange_by: None,
        signatures_by: None,
        larger_by: None,
    },
    // HIPAA Security Rule: transmission and encryption controls review.
    Framework {
        id: "hipaa",
        edition: "45 CFR Part 164 (Security Rule)",
        key_exchange_by: None,
        signatures_by: None,
        larger_by: None,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Fix {
    /// Weak or broken today.
    Now,
    /// By the date in `by`.
    By,
    /// The framework sets no date; keep it in the yearly review.
    Review,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Due {
    pub framework: &'static str,
    pub fix: Fix,
    /// `YYYY-MM-DD`, for `Fix::By`.
    pub by: Option<&'static str>,
}

/// Controls that mean the cryptography is wrong today: weak or small keys,
/// broken or deprecated algorithms and protocols, certificates that do not
/// validate. Exact ids: a word inside an id says nothing on its own (a TLS 1.3
/// policy that only lacks post-quantum key exchange is not "legacy").
/// Certificate lifetime controls are not here: the 47-day limit is a future
/// CA/Browser Forum rule, not weak cryptography today.
const WRONG_TODAY: &[&str] = &[
    "adcs.ca.weak-key",
    "adcs.ca.weak-signature",
    "adcs.template.weak-algorithm",
    "aws.acm.expired",
    "aws.acm.weak-key",
    "aws.apigw.version-deprecated",
    "aws.cloudfront.origin-version-deprecated",
    "aws.cloudfront.version-deprecated",
    "aws.elasticache.tls-disabled",
    "aws.elasticache.tls-optional",
    "aws.elb.version-deprecated",
    "aws.iam-cert.expired",
    "aws.iam-cert.weak-key",
    "aws.msk.in-cluster-plaintext",
    "aws.msk.plaintext-allowed",
    "aws.rds.legacy-ca",
    "aws.rds.tls-not-enforced",
    "azure.apim.backend-version-deprecated",
    "azure.apim.version-deprecated",
    "azure.appgw.version-deprecated",
    "azure.appservice.version-deprecated",
    "azure.broker.legacy-tls",
    "azure.db.legacy-tls",
    "azure.db.tls-disabled",
    "azure.frontdoor.version-deprecated",
    "azure.keyvault.weak-key",
    "azure.redis.legacy-tls",
    "azure.redis.non-tls-port",
    "azure.storage.version-deprecated",
    "binary.crypto.embedded-key",
    "binary.crypto.outdated-library",
    "cloudflare.tls.flexible-mode",
    "cloudflare.tls.legacy-version",
    "code.cipher.weak",
    "code.hash.weak",
    "dns.dnssec.small-key",
    "dns.dnssec.weak-algorithm",
    "dns.dnssec.weak-digest",
    "entra.certificate.weak-key",
    "gcp.cert.expired",
    "gcp.cert.weak-key",
    "gcp.lb.version-deprecated",
    "gcp.redis.tls-disabled",
    "gcp.sql.ssl-not-required",
    "host.cert.expired",
    "host.cert.weak-key",
    "host.cert.weak-signature",
    "host.config.ssh.broken",
    "host.config.tls.deprecated",
    "host.config.tls.weak-cipher",
    "host.key.dsa",
    "host.library.openssl.deprecated",
    "host.ssh.key.broken",
    "http.hsts.invalid",
    "iac.key.weak",
    "iac.tls.legacy-protocol",
    "ike.encr.weak",
    "ike.hash.weak",
    "ike.kex.weak-group",
    "k8s.cert-manager.weak-key",
    "k8s.ingress.weak-tls",
    "k8s.mesh.mtls-disabled",
    "k8s.mesh.mtls-permissive",
    "mtls.client.unconstrained-ca-list",
    "mtls.client.weak-sig-alg",
    "oidc.issuer-mismatch",
    "oidc.jwks.cert-expired",
    "oidc.jwks.weak-key",
    "quic.version.legacy-draft",
    "saml.cert.expired",
    "saml.cert.weak-key",
    "saml.metadata.expired",
    "saml.metadata.weak-signature",
    "sectigo.cert.expired",
    "sectigo.cert.weak-key",
    "sectigo.cert.weak-signature",
    "ssh.cipher.broken",
    "ssh.hostkey.broken",
    "ssh.hostkey.dsa",
    "ssh.kex.broken",
    "ssh.mac.broken",
    "ssh.protocol.v1",
    "tls.cert.expired",
    "tls.cert.expiring-soon",
    "tls.cert.invalid",
    "tls.cert.name-mismatch",
    "tls.cert.untrusted",
    "tls.cert.weak-key",
    "tls.cert.weak-signature",
    "tls.kex.weak-params",
    "tls.suite.broken",
    "tls.suite.no-forward-secrecy",
    "tls.version.deprecated",
    "tls.version.ssl3",
    "vault.pki.weak-ca-key",
    "vault.transit.weak-cipher",
];

/// Parts of a control id that mean the cryptography is quantum-vulnerable.
const QUANTUM: &[&str] = &[
    "quantum-vulnerable",
    "no-pq",
    "pq-unconfirmed",
    "draft-only",
    "pq-not-preferred",
];

/// When one framework wants this finding fixed. `class` is the soonest-dated
/// algorithm the finding names, if it names one. `None` for an unknown framework
/// id or a control that is not a cryptography rule.
pub fn due_under(control: &str, class: Option<KeyClass>, framework: &str) -> Option<Due> {
    let f = FRAMEWORKS.iter().find(|f| f.id == framework)?;
    // Mail transport policy (MTA-STS, DANE, TLS-RPT) is not an algorithm rule.
    if control.starts_with("mail.") {
        return None;
    }
    let now = Due {
        framework: f.id,
        fix: Fix::Now,
        by: None,
    };
    if WRONG_TODAY.contains(&control) {
        return Some(now);
    }
    if !QUANTUM.iter().any(|w| control.contains(w)) {
        return None;
    }
    let by = if let (Some(_), Some(KeyClass::NotAllowed)) = (f.larger_by, class) {
        return Some(now);
    } else if let (Some(_), Some(KeyClass::Larger)) = (f.larger_by, class) {
        f.larger_by
    } else if ScoreCategory::of_control(control) == ScoreCategory::FutureConfidentiality {
        f.key_exchange_by
    } else {
        f.signatures_by
    };
    Some(match by {
        Some(d) => Due {
            framework: f.id,
            fix: Fix::By,
            by: Some(d),
        },
        None => Due {
            framework: f.id,
            fix: Fix::Review,
            by: None,
        },
    })
}

/// When each of the organisation's frameworks wants this finding fixed, in the order given.
/// The title and items say which algorithms the finding is about.
pub fn due(control: &str, title: &str, items: &[String], frameworks: &[String]) -> Vec<Due> {
    let class = key_class::of_finding(control, title, items);
    frameworks
        .iter()
        .filter_map(|f| due_under(control, class, f))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrong_today_is_due_now_everywhere() {
        for f in FRAMEWORKS {
            for c in [
                "tls.version.deprecated",
                "tls.version.ssl3",
                "tls.suite.broken",
                "tls.kex.weak-params",
                "tls.cert.expired",
                "tls.cert.weak-key",
                "ssh.hostkey.dsa",
                "ssh.protocol.v1",
                "dns.dnssec.small-key",
                "azure.keyvault.weak-key",
            ] {
                assert_eq!(
                    due_under(c, None, f.id).map(|d| d.fix),
                    Some(Fix::Now),
                    "{c} {}",
                    f.id
                );
            }
        }
    }

    #[test]
    fn quantum_vulnerable_takes_the_framework_date() {
        let d = due_under("tls.kex.no-pq", None, "asd_ism");
        assert_eq!(d.map(|d| (d.fix, d.by)), Some((Fix::By, Some("2030-12-31"))));
        let d = due_under("tls.kex.no-pq", None, "cnsa_2");
        assert_eq!(d.map(|d| d.by), Some(Some("2033-12-31")));
        let d = due_under("tls.cert.quantum-vulnerable", None, "ncsc");
        assert_eq!(d.map(|d| (d.fix, d.by)), Some((Fix::By, Some("2035-12-31"))));
        // Signatures outside the certificate controls still get a date, not "now".
        let d = due_under("saml.keys.quantum-vulnerable", None, "asd_ism");
        assert_eq!(d.map(|d| d.fix), Some(Fix::By));
        let d = due_under("dns.dnssec.quantum-vulnerable", None, "eu_pqc");
        assert_eq!(d.map(|d| d.fix), Some(Fix::By));
        let d = due_under("tls.kex.no-pq", None, "pci_dss_4");
        assert_eq!(d.map(|d| d.fix), Some(Fix::Review));
        // Neither regulation sets a post-quantum date.
        for review_only in ["apra_cps_234", "dora", "iso_27001", "soc_2", "hipaa"] {
            assert_eq!(
                due_under("tls.kex.no-pq", None, review_only).map(|d| d.fix),
                Some(Fix::Review),
                "{review_only}"
            );
        }
    }

    #[test]
    fn nist_dates_follow_the_algorithm_and_size() {
        let nist = |control: &str, title: &str, items: &[&str]| {
            let items: Vec<String> = items.iter().map(|i| (*i).to_owned()).collect();
            due(control, title, &items, &["nist_ir_8547".to_owned()])
                .first()
                .map(|d| (d.fix, d.by))
        };
        let cert = |alg: &str| {
            nist(
                "tls.cert.quantum-vulnerable",
                &format!("Certificate key can be broken by a quantum computer: {alg}"),
                &[],
            )
        };
        let y2027 = Some((Fix::By, Some("2027-12-31")));
        let y2028 = Some((Fix::By, Some("2028-12-31")));
        assert_eq!(cert("ECDSA P-256"), y2027);
        assert_eq!(cert("Ed25519"), y2027);
        assert_eq!(cert("ECDSA P-384"), y2028);
        assert_eq!(cert("RSA-2048"), y2028);
        assert_eq!(cert("RSA-4096"), y2028);
        // Key exchange takes the first date any group on offer has.
        assert_eq!(nist("tls.kex.no-pq", "", &["x25519", "secp384r1"]), y2027);
        assert_eq!(nist("tls.kex.no-pq", "", &["secp384r1"]), y2028);
        assert_eq!(
            nist("ssh.kex.no-pq", "", &["diffie-hellman-group16-sha512"]),
            y2028
        );
        // Nothing says which algorithm: the first date.
        assert_eq!(
            nist("aws.elb.no-pq", "", &["Policy ELBSecurityPolicy-2016-08"]),
            y2027
        );
        // Already disallowed for new signatures.
        assert_eq!(
            nist("code.signature.quantum-vulnerable", "", &["src/a.rs:1 DSA"]),
            Some((Fix::Now, None))
        );
        // An approved hybrid has nothing to fix.
        assert_eq!(nist("tls.kex.pq-hybrid", "", &["X25519MLKEM768"]), None);
    }

    #[test]
    fn only_nist_dates_depend_on_the_algorithm() {
        for f in FRAMEWORKS.iter().filter(|f| f.larger_by.is_none()) {
            for control in ["tls.kex.no-pq", "tls.cert.quantum-vulnerable"] {
                let any = due_under(control, None, f.id);
                for class in [KeyClass::NotAllowed, KeyClass::SmallCurve, KeyClass::Larger] {
                    assert_eq!(due_under(control, Some(class), f.id), any, "{}", f.id);
                }
            }
        }
        let dated: Vec<&str> = FRAMEWORKS
            .iter()
            .filter(|f| f.larger_by.is_some())
            .map(|f| f.id)
            .collect();
        assert_eq!(dated, ["nist_ir_8547"]);
    }

    #[test]
    fn words_inside_an_id_do_not_make_it_due_now() {
        for f in FRAMEWORKS {
            // A TLS 1.3 policy that only lacks post-quantum key exchange takes
            // the framework's post-quantum date, not "now".
            assert_ne!(
                due_under("iac.tls.no-pq", None, f.id).map(|d| d.fix),
                Some(Fix::Now),
                "{}",
                f.id
            );
            assert_eq!(
                due_under("iac.tls.legacy-protocol", None, f.id).map(|d| d.fix),
                Some(Fix::Now)
            );
            // Lifetime is not weak cryptography today.
            assert_eq!(due_under("tls.cert.long-lifetime", None, f.id), None, "{}", f.id);
            assert_eq!(due_under("k8s.cert-manager.long-lifetime", None, f.id), None);
            // An id merely containing a listed word is not listed.
            assert_eq!(due_under("iac.tls.legacy-policy", None, f.id), None);
            assert_eq!(due_under("x.weak", None, f.id), None);
        }
        assert_eq!(
            due_under("iac.tls.no-pq", None, "asd_ism").map(|d| (d.fix, d.by)),
            Some((Fix::By, Some("2030-12-31")))
        );
    }

    #[test]
    fn wrong_today_ids_are_sorted_and_unique() {
        let mut sorted = WRONG_TODAY.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, WRONG_TODAY, "keep WRONG_TODAY sorted, each id once");
    }

    #[test]
    fn other_controls_and_frameworks_are_left_out() {
        let ids = vec!["asd_ism".to_owned(), "made_up".to_owned()];
        assert_eq!(due("tls.kex.no-pq", "", &[], &ids).len(), 1);
        assert!(due("mail.tls-rpt.missing", "", &[], &ids).is_empty());
        assert!(due("mail.dane.mismatch", "", &[], &ids).is_empty());
        assert!(due("dns.dnssec.unsigned", "", &[], &ids).is_empty());
        assert!(due("tls.kex.pq-hybrid", "", &[], &ids).is_empty());
    }

    #[test]
    fn soci_follows_the_asd_ism_dates() {
        let find = |id: &str| FRAMEWORKS.iter().find(|f| f.id == id).copied();
        let (Some(asd), Some(soci)) = (find("asd_ism"), find("soci")) else {
            panic!("both frameworks are in the pack");
        };
        assert_eq!(
            (soci.key_exchange_by, soci.signatures_by),
            (asd.key_exchange_by, asd.signatures_by)
        );
        for control in [
            "tls.kex.no-pq",
            "tls.cert.quantum-vulnerable",
            "tls.version.deprecated",
        ] {
            let a = due_under(control, None, "asd_ism").map(|d| (d.fix, d.by));
            assert_eq!(
                due_under(control, None, "soci").map(|d| (d.fix, d.by)),
                a,
                "{control}"
            );
        }
        assert!(due_under("mail.tls-rpt.missing", None, "soci").is_none());
    }

    #[test]
    fn every_framework_names_its_edition() {
        let mut ids: Vec<&str> = FRAMEWORKS.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), FRAMEWORKS.len(), "ids are unique");
        assert!(FRAMEWORKS.iter().all(|f| !f.edition.is_empty()));
    }

    #[test]
    fn dates_are_iso_days() {
        for f in FRAMEWORKS {
            for d in [f.key_exchange_by, f.signatures_by, f.larger_by]
                .into_iter()
                .flatten()
            {
                assert!(
                    d.len() == 10 && d.as_bytes()[4] == b'-' && d.as_bytes()[7] == b'-',
                    "{d}"
                );
            }
        }
    }
}
