use clarypt_core::{EvidenceState, FindingClass, QuantumStatus, Severity};

use crate::dnssec::{
    DnssecPosture, ZoneState, active_keys, digest_retired, quantum_key, retired_algorithm, small_rsa,
};
use crate::http::{HSTS_MIN_MAX_AGE, HstsCheck, HstsResult, age_text};
use crate::ike::{IkeReport, Kind, broken_group, weak_group};
use crate::mail::{DaneState, MailPosture, PolicyState, StsMode};
use crate::oidc::{JwkView, OidcPosture};
use crate::saml::{SamlKey, SamlMetadata, xmldsig_retired};

use super::{Finding, finding};

use EvidenceState::{Completed, Offered, Selected};
use FindingClass::{EcosystemBlocked, FixNow};

/// Findings for a domain's public inbound mail posture.
pub fn mail_findings(p: &MailPosture) -> Vec<Finding> {
    let mut out = Vec::new();
    if p.null_mx || p.mx.is_empty() {
        return out;
    }
    let sts = &p.mta_sts;
    let enforce =
        sts.state == PolicyState::Valid && sts.policy.as_ref().is_some_and(|x| x.mode == StsMode::Enforce);

    if sts.state == PolicyState::Invalid {
        out.push(finding(
            "mail.mta-sts.invalid",
            Severity::Medium,
            FixNow,
            Offered,
            "Email security policy (MTA-STS) is broken, so senders ignore it",
            sts.problems.clone(),
            "Fix the policy at https://mta-sts.<domain>/.well-known/mta-sts.txt and keep exactly one _mta-sts TXT record.",
        ));
    }
    let uncovered: Vec<String> =
        p.mx.iter()
            .filter(|h| h.sts_covered == Some(false))
            .map(|h| h.host.clone())
            .collect();
    if !uncovered.is_empty() {
        out.push(finding(
            "mail.mta-sts.mx-not-covered",
            if enforce { Severity::High } else { Severity::Medium },
            FixNow,
            Offered,
            if enforce {
                "Mail servers missing from the MTA-STS policy will not get mail"
            } else {
                "MX hosts missing from the MTA-STS policy"
            },
            uncovered,
            "Add an mx line for each MX host to the MTA-STS policy, then change the id in the _mta-sts TXT record.",
        ));
    }

    let dane_unknown =
        p.mx.iter()
            .any(|h| matches!(h.dane, DaneState::NotChecked | DaneState::LookupFailed(_)));
    let dane_everywhere = p.mx.iter().all(|h| h.dane == DaneState::Published);
    if !enforce && !dane_everywhere && !dane_unknown {
        let mut items = vec![match (&sts.state, sts.policy.as_ref().map(|x| x.mode)) {
            (PolicyState::Valid, Some(StsMode::Testing)) => "MTA-STS: testing mode".to_owned(),
            (PolicyState::Valid, Some(StsMode::None)) => "MTA-STS: mode none".to_owned(),
            (PolicyState::Invalid, _) => "MTA-STS: invalid".to_owned(),
            _ => "MTA-STS: none".to_owned(),
        }];
        for h in p.mx.iter().filter(|h| h.dane != DaneState::Published) {
            items.push(format!("DANE: none on {}", h.host));
        }
        out.push(finding(
            "mail.tls.not-enforced",
            Severity::Medium,
            FixNow,
            Offered,
            "Email to this domain can be sent without encryption",
            items,
            "Publish an MTA-STS policy in enforce mode, or sign the zone with DNSSEC and publish DANE TLSA records for every MX host.",
        ));
    }

    let not_validated: Vec<String> =
        p.mx.iter()
            .filter_map(|h| match &h.dane {
                DaneState::NotValidated(why) => Some(format!("{}: {why}", h.host)),
                _ => None,
            })
            .collect();
    if !not_validated.is_empty() {
        out.push(finding(
            "mail.dane.not-validated",
            Severity::Medium,
            FixNow,
            Offered,
            "DANE records are not protected by DNSSEC, so senders ignore them",
            not_validated,
            "Sign the zones of the domain and its MX hosts with DNSSEC and publish DS records at the parent, or remove the TLSA records.",
        ));
    }
    let failed: Vec<String> =
        p.mx.iter()
            .filter_map(|h| match &h.dane {
                DaneState::LookupFailed(e) => Some(format!("{}: {e}", h.host)),
                _ => None,
            })
            .collect();
    if !failed.is_empty() {
        out.push(finding(
            "mail.dane.lookup-failed",
            Severity::Medium,
            FixNow,
            Offered,
            "DANE records cannot be looked up, so some senders hold mail",
            failed,
            "Check the DNSSEC signatures of the MX host's zone, for example with dnsviz.net.",
        ));
    }
    let unusable: Vec<String> =
        p.mx.iter()
            .filter(|h| h.dane == DaneState::Unusable)
            .map(|h| h.host.clone())
            .collect();
    if !unusable.is_empty() {
        out.push(finding(
            "mail.dane.unusable",
            Severity::Low,
            FixNow,
            Offered,
            "DANE records are of a type mail senders ignore",
            unusable,
            "Publish DANE-EE (3 1 1) or DANE-TA (2 1 1) records instead.",
        ));
    }
    let mismatched: Vec<String> =
        p.mx.iter()
            .flat_map(|h| {
                h.dane_checks
                    .iter()
                    .filter(|c| !c.matched() && **c != clarypt_tls::DaneMatch::NotChecked)
                    .map(move |c| {
                        let why = match c {
                            clarypt_tls::DaneMatch::TrustAnchorChainFails(d) => {
                                format!("chain does not verify to the DANE-TA certificate: {d}")
                            }
                            _ => "no TLSA record matches the certificate".to_owned(),
                        };
                        format!("{}: {why}", h.host)
                    })
            })
            .collect();
    if !mismatched.is_empty() {
        out.push(finding(
            "mail.dane.mismatch",
            Severity::High,
            FixNow,
            Completed,
            "Mail certificate does not match its DANE records, so some senders will not deliver",
            mismatched,
            "Publish TLSA records for the current certificate key before changing certificates, and keep the old record until the change is done.",
        ));
    }
    if matches!(p.tls_rpt.state, PolicyState::Absent | PolicyState::Invalid) {
        out.push(finding(
            "mail.tls-rpt.missing",
            Severity::Info,
            FixNow,
            Offered,
            "No address set for email encryption reports (TLS-RPT)",
            if p.tls_rpt.problems.is_empty() {
                vec![format!("No TXT record at _smtp._tls.{}", p.domain)]
            } else {
                p.tls_rpt.problems.clone()
            },
            "Publish a TXT record at _smtp._tls.<domain>, for example \"v=TLSRPTv1; rua=mailto:tls-reports@<domain>\".",
        ));
    }
    out
}

/// Findings for an IKEv2 gateway. Nothing past IKE_SA_INIT is sent, so the
/// evidence is what the gateway selected from each offer.
pub fn ike_findings(r: &IkeReport) -> Vec<Finding> {
    let mut out = Vec::new();
    if !r.answered {
        return out;
    }
    let groups: Vec<_> = r.accepted(Kind::KeyExchange).collect();
    let weak: Vec<String> = groups
        .iter()
        .filter(|g| weak_group(g.id))
        .map(|g| g.name.to_owned())
        .collect();
    if !weak.is_empty() {
        let broken = groups.iter().any(|g| broken_group(g.id));
        out.push(finding(
            "ike.kex.weak-group",
            if broken { Severity::High } else { Severity::Medium },
            FixNow,
            Selected,
            "VPN sets up connections with weak keys",
            weak,
            "Remove MODP groups under 2048 bits and groups 22, 23 and 24. Use ECP-384, or MODP-3072 and above.",
        ));
    }
    let ciphers: Vec<_> = r
        .accepted(Kind::Encryption)
        .filter(|e| matches!(e.id, 2 | 3))
        .collect();
    if !ciphers.is_empty() {
        out.push(finding(
            "ike.encr.weak",
            if ciphers.iter().any(|e| e.id == 2) {
                Severity::High
            } else {
                Severity::Medium
            },
            FixNow,
            Selected,
            "VPN accepts broken encryption (DES or 3DES)",
            ciphers.iter().map(|e| e.name.to_owned()).collect(),
            "Remove DES and 3DES. Use AES-GCM, or AES-CBC with a SHA-2 integrity algorithm.",
        ));
    }
    let hashes: Vec<String> = r
        .accepted(Kind::Prf)
        .chain(r.accepted(Kind::Integrity))
        .filter(|h| matches!(h.id, 1 | 2))
        .map(|h| match h.kind {
            Kind::Prf => format!("PRF {}", h.name),
            _ => format!("integrity {}", h.name),
        })
        .collect();
    if !hashes.is_empty() {
        let md5 = hashes.iter().any(|h| h.contains("MD5"));
        out.push(finding(
            "ike.hash.weak",
            if md5 { Severity::Medium } else { Severity::Low },
            FixNow,
            Selected,
            "VPN accepts broken hashes (MD5 or SHA-1)",
            hashes,
            "Remove MD5 and SHA-1. Use SHA2-256 or stronger, or an AEAD cipher such as AES-GCM.",
        ));
    }
    let pq_accepted = r.accepted(Kind::AdditionalKeyExchange).next().is_some();
    if !pq_accepted {
        out.push(finding(
            "ike.kex.no-pq",
            Severity::High,
            FixNow,
            Selected,
            "VPN traffic could be read later by a quantum computer",
            groups.iter().map(|g| g.name.to_owned()).collect(),
            "Add ML-KEM-768 as an additional key exchange (RFC 9370). strongSwan 6 supports it.",
        ));
    } else if !r.chosen.is_empty()
        && !r
            .chosen
            .iter()
            .any(|a| a.kind == Kind::AdditionalKeyExchange && a.id != 0)
    {
        out.push(finding(
            "ike.kex.pq-not-preferred",
            Severity::Medium,
            FixNow,
            Selected,
            "VPN supports post-quantum encryption but does not use it first",
            r.chosen.iter().map(|a| a.name.to_owned()).collect(),
            "Put the proposals with ML-KEM first in the gateway's configuration.",
        ));
    }
    out
}

/// Findings for one host's HSTS header. Nothing when it was not checked.
pub fn hsts_findings(h: &HstsCheck) -> Vec<Finding> {
    const SET: &str = "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response, once every subdomain serves HTTPS.";
    let item = |extra: &str| vec![format!("{} {extra}", h.url).trim_end().to_owned()];
    match &h.result {
        HstsResult::NotChecked { .. } => Vec::new(),
        HstsResult::Missing => vec![finding(
            "http.hsts.missing",
            Severity::Low,
            FixNow,
            Completed,
            "Browsers are not told to always use HTTPS (HSTS)",
            item(""),
            SET,
        )],
        HstsResult::Off => vec![finding(
            "http.hsts.missing",
            Severity::Low,
            FixNow,
            Completed,
            "Browsers are told they may stop using HTTPS (HSTS max-age=0)",
            item(""),
            SET,
        )],
        HstsResult::Invalid { reason } => vec![finding(
            "http.hsts.invalid",
            Severity::Low,
            FixNow,
            Completed,
            "Browsers ignore the always-use-HTTPS setting (HSTS)",
            item(&format!("({reason})")),
            "Send one Strict-Transport-Security header with a numeric max-age and each directive once.",
        )],
        HstsResult::Set { policy } if policy.max_age < HSTS_MIN_MAX_AGE => vec![finding(
            "http.hsts.short-max-age",
            Severity::Low,
            FixNow,
            Completed,
            "The always-use-HTTPS setting (HSTS) lasts under a year",
            item(&format!(
                "(max-age={}, {})",
                policy.max_age,
                age_text(policy.max_age)
            )),
            "Raise max-age to at least 31536000 (one year).",
        )],
        HstsResult::Set { .. } => Vec::new(),
    }
}

/// Findings for the zone holding a domain. Algorithm and key findings rest on
/// the published records, so they stand even when validation was not checked.
pub fn dnssec_findings(p: &DnssecPosture) -> Vec<Finding> {
    let mut out = Vec::new();
    let zone = p.zone.clone().unwrap_or_else(|| p.domain.clone());
    let key = |k: &crate::dnssec::KeyView| {
        let bits = k.bits.map(|b| format!(", {b} bits")).unwrap_or_default();
        format!(
            "{zone} {} {}: {} ({}){bits}",
            k.role, k.key_tag, k.algorithm_name, k.algorithm
        )
    };
    match &p.state {
        ZoneState::Bogus { reason } => out.push(finding(
            "dns.dnssec.bogus",
            Severity::High,
            FixNow,
            Completed,
            "DNS signatures (DNSSEC) fail, so some users cannot reach this domain",
            vec![format!("{zone}: {reason}")],
            "Make the DS record at the registrar match a published KSK, or re-sign the zone. Validating resolvers answer SERVFAIL for every name in it until then.",
        )),
        ZoneState::NoDs => out.push(finding(
            "dns.dnssec.no-ds",
            Severity::Medium,
            FixNow,
            Completed,
            "DNS is signed, but signing is not turned on at the registrar",
            vec![zone.clone()],
            "Publish a SHA-256 DS record for the KSK at the registrar.",
        )),
        ZoneState::Unsigned => out.push(finding(
            "dns.dnssec.unsigned",
            Severity::Info,
            FixNow,
            Completed,
            "DNS answers are not signed (DNSSEC), so they can be faked",
            vec![zone.clone()],
            "Sign the zone with algorithm 14 (ECDSAP384SHA384), or 13 if your DNS host does not offer 14, and publish its DS record at the registrar.",
        )),
        ZoneState::Validated | ZoneState::NotChecked { .. } => {}
    }
    let retired: Vec<String> = active_keys(p).filter(|k| retired_algorithm(k)).map(key).collect();
    if !retired.is_empty() {
        out.push(finding(
            "dns.dnssec.weak-algorithm",
            Severity::Medium,
            FixNow,
            Offered,
            "DNS signing uses an old method that is being retired",
            retired,
            "Roll the zone to algorithm 14 (ECDSAP384SHA384), or 13 if your DNS host does not offer 14. Validators are dropping SHA-1, and then treat the zone as unsigned.",
        ));
    }
    let small: Vec<String> = active_keys(p).filter(|k| small_rsa(k)).map(key).collect();
    if !small.is_empty() {
        out.push(finding(
            "dns.dnssec.small-key",
            Severity::Medium,
            FixNow,
            Offered,
            "DNS signing keys are too small",
            small,
            "Use RSA keys of at least 2048 bits, or roll to algorithm 14 (ECDSAP384SHA384).",
        ));
    }
    let weak_ds: Vec<String> =
        p.ds.iter()
            .filter(|d| digest_retired(d.digest_type))
            .map(|d| format!("{zone} DS {}: {}", d.key_tag, d.digest_name))
            .collect();
    if !weak_ds.is_empty() {
        out.push(finding(
            "dns.dnssec.weak-digest",
            Severity::Low,
            FixNow,
            Offered,
            "The registrar's DNS signing record (DS) uses an old hash",
            weak_ds,
            "Publish a SHA-256 DS record at the registrar and remove the SHA-1 or GOST one.",
        ));
    }
    let mut quantum: Vec<String> = Vec::new();
    for k in active_keys(p).filter(|k| quantum_key(k)) {
        let item = format!("{} ({})", k.algorithm_name, k.algorithm);
        if !quantum.contains(&item) {
            quantum.push(item);
        }
    }
    if !quantum.is_empty() {
        out.push(finding(
            "dns.dnssec.quantum-vulnerable",
            Severity::Low,
            EcosystemBlocked,
            Offered,
            "DNS signatures can be broken by a quantum computer",
            quantum,
            "Track only. No post-quantum DNSSEC algorithm is standardised yet.",
        ));
    }
    out
}

/// Findings for an OpenID provider's discovery document and published keys.
/// Keys are evidence of publication only: which one signs tokens is unknown.
pub fn oidc_findings(p: &OidcPosture, now: i64) -> Vec<Finding> {
    let mut out = Vec::new();
    let leaked: Vec<String> = p
        .keys
        .iter()
        .filter(|k| !k.private_members.is_empty())
        .map(|k| format!("{} (has {})", k.label(), k.private_members.join(", ")))
        .collect();
    if !leaked.is_empty() {
        out.push(finding(
            "oidc.jwks.private-key",
            Severity::Critical,
            FixNow,
            Offered,
            "Secret sign-in keys are published for anyone to read",
            leaked,
            "Remove these keys from the JWKS now and replace them. Anyone who fetched them can sign tokens. Publish public members only.",
        ));
    }
    let small: Vec<String> = p
        .keys
        .iter()
        .filter(|k| k.kty == "RSA" && k.bits.is_some_and(|b| b < 2048))
        .map(JwkView::label)
        .collect();
    if !small.is_empty() {
        out.push(finding(
            "oidc.jwks.weak-key",
            Severity::High,
            FixNow,
            Offered,
            "Sign-in token keys are too small",
            small,
            "Replace them with RSA-2048 or larger, or with P-384 keys, and roll clients over.",
        ));
    }
    if let Some(d) = &p.discovery
        && d.id_token_signing_alg_values_supported
            .iter()
            .any(|a| a == "none")
    {
        out.push(finding(
            "oidc.alg.none",
            Severity::Medium,
            FixNow,
            Offered,
            "Sign-in provider allows unsigned tokens",
            vec![p.discovery_url.clone().unwrap_or_default()],
            "Remove none from id_token_signing_alg_values_supported.",
        ));
    }
    if let Some((asked, said)) = p.issuer_mismatch() {
        out.push(finding(
            "oidc.issuer-mismatch",
            Severity::Medium,
            FixNow,
            Offered,
            "Sign-in settings name a different provider",
            vec![format!("asked for {asked}, the document says {said}")],
            "Serve each issuer's discovery document at its own URL with that exact issuer value. Clients reject a mismatch.",
        ));
    }
    if let Some(uri) = p.jwks_uri.as_deref().filter(|u| u.starts_with("http://")) {
        out.push(finding(
            "oidc.jwks.plain-http",
            Severity::High,
            FixNow,
            Offered,
            "Sign-in keys are served without encryption",
            vec![uri.to_owned()],
            "Serve the JWKS over HTTPS and update jwks_uri. Over HTTP an attacker can swap in their own keys.",
        ));
    }
    let expired: Vec<String> = p
        .keys
        .iter()
        .filter_map(|k| {
            let c = k.cert.as_ref()?;
            (c.not_after < now).then(|| {
                format!(
                    "{} (certificate expired {})",
                    k.label(),
                    crate::cbom::rfc3339(c.not_after)
                )
            })
        })
        .collect();
    if !expired.is_empty() {
        out.push(finding(
            "oidc.jwks.cert-expired",
            Severity::Low,
            FixNow,
            Offered,
            "Sign-in keys have expired certificates",
            expired,
            "Remove retired keys from the JWKS, or reissue their certificates.",
        ));
    }
    let quantum: Vec<String> = p
        .keys
        .iter()
        .filter(|k| k.status == QuantumStatus::QuantumVulnerable)
        .map(JwkView::label)
        .collect();
    if !quantum.is_empty() {
        out.push(finding(
            "oidc.jwks.quantum-vulnerable",
            Severity::Low,
            EcosystemBlocked,
            Offered,
            "Sign-in token keys can be broken by a quantum computer",
            quantum,
            "Track only. Plan ML-DSA keys once the provider and its clients support them.",
        ));
    }
    out
}

/// Findings for one SAML metadata document. Keys are evidence of publication
/// only: which one signs assertions is unknown.
pub fn saml_findings(m: &SamlMetadata, now: i64) -> Vec<Finding> {
    let mut out = Vec::new();
    let broken: Vec<String> = m
        .keys
        .iter()
        .filter(|k| k.status == QuantumStatus::ClassicallyBroken)
        .map(SamlKey::label)
        .collect();
    if !broken.is_empty() {
        out.push(finding(
            "saml.cert.weak-key",
            Severity::High,
            FixNow,
            Offered,
            "Single sign-on (SAML) keys can be broken today",
            broken,
            "Replace them with RSA-2048 or larger, or P-384 keys. Publish the new certificate next to the old one before switching.",
        ));
    }
    let weak: Vec<String> = m
        .signature_methods
        .iter()
        .chain(&m.digest_methods)
        .filter(|a| xmldsig_retired(a))
        .cloned()
        .collect();
    if !weak.is_empty() {
        out.push(finding(
            "saml.metadata.weak-signature",
            Severity::Medium,
            FixNow,
            Offered,
            "Single sign-on settings are signed with SHA-1, which is broken",
            weak,
            "Sign the metadata with rsa-sha256 and a SHA-256 digest.",
        ));
    }
    if let Some(t) = m.valid_until.filter(|t| *t < now) {
        out.push(finding(
            "saml.metadata.expired",
            Severity::Medium,
            FixNow,
            Offered,
            "Single sign-on settings have expired",
            vec![format!("validUntil {}", crate::cbom::rfc3339(t))],
            "Publish metadata with a validUntil date in the future and refresh it before that date. Consumers that honour validUntil refuse it.",
        ));
    }
    let expired: Vec<String> = m
        .keys
        .iter()
        .filter(|k| k.not_after < now)
        .map(|k| format!("{} (expired {})", k.label(), crate::cbom::rfc3339(k.not_after)))
        .collect();
    if !expired.is_empty() {
        out.push(finding(
            "saml.cert.expired",
            Severity::Low,
            FixNow,
            Offered,
            "Single sign-on certificates have expired",
            expired,
            "Publish a new certificate next to the old one, switch signing to it, then remove the old one.",
        ));
    }
    if !m.unreadable.is_empty() {
        out.push(finding(
            "saml.cert.unreadable",
            Severity::Low,
            FixNow,
            Offered,
            "Single sign-on certificates cannot be read",
            m.unreadable.clone(),
            "Publish each certificate as base64 DER in ds:X509Certificate.",
        ));
    }
    let quantum: Vec<String> = m
        .keys
        .iter()
        .filter(|k| k.status == QuantumStatus::QuantumVulnerable)
        .map(SamlKey::label)
        .collect();
    if !quantum.is_empty() {
        out.push(finding(
            "saml.keys.quantum-vulnerable",
            Severity::Low,
            EcosystemBlocked,
            Offered,
            "Single sign-on keys can be broken by a quantum computer",
            quantum,
            "Track only. XML signatures have no standard post-quantum algorithm yet.",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    mod dnssec {
        use super::super::dnssec_findings;
        use crate::dnssec::*;

        fn key(role: &'static str, tag: u16, algorithm: u8, bits: Option<u32>) -> KeyView {
            KeyView {
                role,
                key_tag: tag,
                algorithm,
                algorithm_name: algorithm_name(algorithm),
                bits,
                revoked: false,
            }
        }

        fn posture(state: ZoneState, keys: Vec<KeyView>, ds: &[(u8, u8)]) -> DnssecPosture {
            DnssecPosture {
                domain: "example.com".into(),
                zone: Some("example.com".into()),
                state,
                keys,
                ds: ds
                    .iter()
                    .map(|(a, d)| DsView {
                        key_tag: 1,
                        algorithm: *a,
                        algorithm_name: algorithm_name(*a),
                        digest_type: *d,
                        digest_name: digest_name(*d),
                    })
                    .collect(),
                errors: Vec::new(),
            }
        }

        fn controls(p: &DnssecPosture) -> Vec<&'static str> {
            dnssec_findings(p).iter().map(|f| f.control).collect()
        }

        #[test]
        fn modern_signed_zone_is_track_only() {
            let p = posture(
                ZoneState::Validated,
                vec![key("KSK", 1, 13, None), key("ZSK", 2, 13, None)],
                &[(13, 2)],
            );
            assert_eq!(controls(&p), ["dns.dnssec.quantum-vulnerable"]);
            assert_eq!(dnssec_findings(&p)[0].items, ["ECDSAP256SHA256 (13)"]);
        }

        #[test]
        fn legacy_zone_lists_each_problem() {
            let p = posture(
                ZoneState::Validated,
                vec![key("KSK", 1, 5, Some(2048)), key("ZSK", 2, 8, Some(1024))],
                &[(5, 1), (5, 2)],
            );
            assert_eq!(
                controls(&p),
                [
                    "dns.dnssec.weak-algorithm",
                    "dns.dnssec.small-key",
                    "dns.dnssec.weak-digest",
                    "dns.dnssec.quantum-vulnerable"
                ]
            );
            let f = dnssec_findings(&p);
            assert_eq!(f[0].items, ["example.com KSK 1: RSASHA1 (5), 2048 bits"]);
            assert_eq!(f[1].items, ["example.com ZSK 2: RSASHA256 (8), 1024 bits"]);
        }

        #[test]
        fn revoked_keys_do_not_count() {
            let mut old = key("KSK", 9, 5, Some(1024));
            old.revoked = true;
            let p = posture(
                ZoneState::Validated,
                vec![old, key("KSK", 1, 13, None)],
                &[(13, 2)],
            );
            assert_eq!(controls(&p), ["dns.dnssec.quantum-vulnerable"]);
        }

        #[test]
        fn states_map_to_controls() {
            assert_eq!(
                controls(&posture(ZoneState::Unsigned, vec![], &[])),
                ["dns.dnssec.unsigned"]
            );
            assert_eq!(
                controls(&posture(ZoneState::NoDs, vec![key("KSK", 1, 15, None)], &[]))[0],
                "dns.dnssec.no-ds"
            );
            let bogus = posture(
                ZoneState::Bogus { reason: "x".into() },
                vec![key("KSK", 1, 13, None)],
                &[(13, 2)],
            );
            assert_eq!(controls(&bogus)[0], "dns.dnssec.bogus");
            let unknown = posture(ZoneState::NotChecked { reason: "x".into() }, vec![], &[]);
            assert!(controls(&unknown).is_empty());
            assert!(!unknown.assessed());
        }
    }

    mod oidc {
        use super::super::oidc_findings;
        use crate::oidc::*;

        fn posture(jwks: &str, algs: &[&str]) -> OidcPosture {
            OidcPosture {
                issuer: Some("https://id.example.com".into()),
                discovery_url: Some(discovery_url("https://id.example.com")),
                discovery: Some(Discovery {
                    issuer: Some("https://id.example.com".into()),
                    jwks_uri: Some("https://id.example.com/keys".into()),
                    id_token_signing_alg_values_supported: algs.iter().map(|a| (*a).to_owned()).collect(),
                }),
                jwks_uri: Some("https://id.example.com/keys".into()),
                jwks_read: true,
                keys: parse_jwks(jwks.as_bytes()).unwrap_or_else(|e| panic!("{e}")),
                errors: Vec::new(),
            }
        }

        fn controls(p: &OidcPosture) -> Vec<&'static str> {
            oidc_findings(p, 0).iter().map(|f| f.control).collect()
        }

        #[test]
        fn ordinary_provider_is_track_only() {
            let p = posture(
                r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"a","use":"sig"}]}"#,
                &["ES256"],
            );
            assert_eq!(controls(&p), ["oidc.jwks.quantum-vulnerable"]);
            assert_eq!(oidc_findings(&p, 0)[0].items, ["kid a: EC P-256 (signing)"]);
        }

        #[test]
        fn each_problem_has_its_control() {
            // A 1024-bit modulus: 128 bytes of 0xff.
            let n = "_".repeat(170) + "w";
            let p = posture(
                &format!(r#"{{"keys":[{{"kty":"RSA","kid":"old","n":"{n}","e":"AQAB","d":"x"}}]}}"#),
                &["RS256", "none"],
            );
            assert_eq!(
                controls(&p),
                [
                    "oidc.jwks.private-key",
                    "oidc.jwks.weak-key",
                    "oidc.alg.none",
                    "oidc.jwks.quantum-vulnerable"
                ]
            );
        }

        #[test]
        fn ml_dsa_keys_are_not_quantum_findings() {
            let p = posture(
                r#"{"keys":[{"kty":"AKP","alg":"ML-DSA-65","pub":"a"}]}"#,
                &["ML-DSA-65"],
            );
            assert!(controls(&p).is_empty());
        }
    }

    mod saml {
        use super::super::saml_findings;
        use crate::saml::*;
        use clarypt_core::QuantumStatus;

        fn key(status: QuantumStatus, algorithm: &str, not_after: i64) -> SamlKey {
            SamlKey {
                entity_id: "https://idp.example.test".into(),
                role: "IDPSSODescriptor".into(),
                purpose: "signing".into(),
                subject: "CN=idp".into(),
                algorithm: algorithm.into(),
                bits: None,
                status,
                not_after,
                sha256: String::new(),
                active_use: "unknown",
            }
        }

        fn controls(m: &SamlMetadata, now: i64) -> Vec<&'static str> {
            saml_findings(m, now).iter().map(|f| f.control).collect()
        }

        #[test]
        fn current_metadata_is_track_only() {
            let m = SamlMetadata {
                keys: vec![key(QuantumStatus::QuantumVulnerable, "RSA-2048", 2_000_000_000)],
                signature_methods: vec!["http://www.w3.org/2001/04/xmldsig-more#rsa-sha256".into()],
                valid_until: Some(2_000_000_000),
                ..SamlMetadata::default()
            };
            assert_eq!(controls(&m, 1_800_000_000), ["saml.keys.quantum-vulnerable"]);
        }

        #[test]
        fn each_problem_has_its_control() {
            let m = SamlMetadata {
                keys: vec![key(QuantumStatus::ClassicallyBroken, "RSA-1024", 1)],
                signature_methods: vec!["http://www.w3.org/2000/09/xmldsig#rsa-sha1".into()],
                digest_methods: vec!["http://www.w3.org/2000/09/xmldsig#sha1".into()],
                valid_until: Some(5),
                unreadable: vec!["x: the certificate is not base64".into()],
                ..SamlMetadata::default()
            };
            assert_eq!(
                controls(&m, 10),
                [
                    "saml.cert.weak-key",
                    "saml.metadata.weak-signature",
                    "saml.metadata.expired",
                    "saml.cert.expired",
                    "saml.cert.unreadable"
                ]
            );
        }
    }

    mod hsts {
        use super::super::hsts_findings;
        use crate::http::*;

        fn check(result: HstsResult) -> HstsCheck {
            HstsCheck {
                host: "example.com".into(),
                url: "https://example.com/".into(),
                status: Some(200),
                header: None,
                result,
            }
        }

        fn controls(result: HstsResult) -> Vec<&'static str> {
            hsts_findings(&check(result)).iter().map(|f| f.control).collect()
        }

        fn set(max_age: u64) -> HstsResult {
            HstsResult::Set {
                policy: HstsPolicy {
                    max_age,
                    include_subdomains: true,
                    preload: false,
                },
            }
        }

        #[test]
        fn each_state_maps_to_its_control() {
            assert_eq!(controls(HstsResult::Missing), ["http.hsts.missing"]);
            assert_eq!(controls(HstsResult::Off), ["http.hsts.missing"]);
            assert_eq!(
                controls(HstsResult::Invalid {
                    reason: "max-age is missing".into()
                }),
                ["http.hsts.invalid"]
            );
            assert_eq!(controls(set(86_400)), ["http.hsts.short-max-age"]);
            assert!(controls(set(HSTS_MIN_MAX_AGE)).is_empty());
        }

        #[test]
        fn not_checked_is_never_a_finding_or_a_pass() {
            let c = check(HstsResult::NotChecked {
                reason: "timed out".into(),
            });
            assert!(hsts_findings(&c).is_empty());
            assert!(!matches!(c.result, HstsResult::Set { .. }));
        }

        #[test]
        fn short_max_age_names_the_value() {
            let f = hsts_findings(&check(set(300)));
            assert_eq!(f[0].items, ["https://example.com/ (max-age=300, 300 seconds)"]);
        }
    }

    mod mail {
        use super::super::mail_findings;
        use crate::mail::*;
        use clarypt_core::Severity;

        fn host(name: &str, dane: DaneState, covered: Option<bool>) -> MailHost {
            MailHost {
                host: name.into(),
                preference: 10,
                implicit: false,
                address_dnssec: DnssecState::Secure,
                sts_covered: covered,
                dane,
                tlsa: Vec::new(),
                tlsa_records: Vec::new(),
                dane_checks: Vec::new(),
            }
        }

        fn posture(mode: Option<StsMode>, hosts: Vec<MailHost>, rpt: PolicyState) -> MailPosture {
            MailPosture {
                domain: "example.com".into(),
                scope: SCOPE,
                dnssec_validated: true,
                null_mx: false,
                mx_dnssec: DnssecState::Secure,
                mx: hosts,
                mta_sts: MtaSts {
                    state: if mode.is_some() {
                        PolicyState::Valid
                    } else {
                        PolicyState::Absent
                    },
                    id: mode.map(|_| "1".into()),
                    policy: mode.map(|mode| StsPolicy {
                        mode,
                        mx: vec!["mx1.example.com".into()],
                        max_age: 86_400,
                    }),
                    problems: Vec::new(),
                },
                tls_rpt: TlsRpt {
                    state: rpt,
                    rua: Vec::new(),
                    problems: Vec::new(),
                },
                errors: Vec::new(),
            }
        }

        fn controls(p: &MailPosture) -> Vec<(&'static str, Severity)> {
            mail_findings(p).iter().map(|f| (f.control, f.severity)).collect()
        }

        #[test]
        fn enforce_with_reports_is_clean() {
            let p = posture(
                Some(StsMode::Enforce),
                vec![host("mx1.example.com", DaneState::None, Some(true))],
                PolicyState::Valid,
            );
            assert!(controls(&p).is_empty());
        }

        #[test]
        fn nothing_published() {
            let p = posture(
                None,
                vec![host("mx1.example.com", DaneState::None, None)],
                PolicyState::Absent,
            );
            assert_eq!(
                controls(&p),
                vec![
                    ("mail.tls.not-enforced", Severity::Medium),
                    ("mail.tls-rpt.missing", Severity::Info)
                ]
            );
        }

        #[test]
        fn dane_on_every_host_is_enforcement() {
            let p = posture(
                Some(StsMode::Testing),
                vec![host("mx1.example.com", DaneState::Published, Some(true))],
                PolicyState::Valid,
            );
            assert!(controls(&p).is_empty());
        }

        #[test]
        fn uncovered_mx_under_enforce_is_high() {
            let p = posture(
                Some(StsMode::Enforce),
                vec![
                    host("mx1.example.com", DaneState::None, Some(true)),
                    host("mx2.example.com", DaneState::None, Some(false)),
                ],
                PolicyState::Valid,
            );
            let f = mail_findings(&p);
            assert_eq!(
                controls(&p),
                vec![("mail.mta-sts.mx-not-covered", Severity::High)]
            );
            assert_eq!(f[0].items, vec!["mx2.example.com".to_owned()]);
        }

        #[test]
        fn unknown_dane_is_not_reported_as_missing() {
            let p = posture(
                None,
                vec![host("mx1.example.com", DaneState::NotChecked, None)],
                PolicyState::Valid,
            );
            assert!(controls(&p).is_empty());
        }

        #[test]
        fn dane_problems() {
            let mut bad = host("mx1.example.com", DaneState::Published, None);
            bad.dane_checks = vec![clarypt_tls::DaneMatch::EndEntity, clarypt_tls::DaneMatch::NoMatch];
            let p = posture(
                None,
                vec![
                    bad,
                    host("mx2.example.com", DaneState::NotValidated("x".into()), None),
                    host("mx3.example.com", DaneState::Unusable, None),
                ],
                PolicyState::Valid,
            );
            assert_eq!(
                controls(&p),
                vec![
                    ("mail.tls.not-enforced", Severity::Medium),
                    ("mail.dane.not-validated", Severity::Medium),
                    ("mail.dane.unusable", Severity::Low),
                    ("mail.dane.mismatch", Severity::High),
                ]
            );
        }

        #[test]
        fn null_mx_has_no_findings() {
            let mut p = posture(None, Vec::new(), PolicyState::Absent);
            p.null_mx = true;
            assert!(controls(&p).is_empty());
        }
    }
}
