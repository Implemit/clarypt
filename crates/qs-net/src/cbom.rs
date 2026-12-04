//! CycloneDX 1.6 CBOM from scan evidence.
//!
//! Each tested leg becomes a `protocol` asset whose cipher suites reference
//! `algorithm` assets by `bom-ref`; certificates reference their signature
//! algorithm and public key. Relationships are also written to `dependencies`
//! so consumers that ignore crypto references still see them.

use std::collections::BTreeMap;

use qshift_core::{Auth, Cipher, CipherSuite, Kex, NamedGroup, QuantumStatus, TlsVersion};
use qshift_tls::VersionSupport;
use serde_json::{Value, json};

use crate::scan::TlsReport;
use crate::ssh::SshServer;

/// Algorithm assets, keyed by bom-ref so each appears once.
#[derive(Default)]
struct Algorithms(BTreeMap<String, Value>);

impl Algorithms {
    fn add(&mut self, name: &str, primitive: &str, nist_level: u8, oid: Option<&str>) -> String {
        let r = format!("crypto/algorithm/{}", name.to_ascii_lowercase());
        self.0.entry(r.clone()).or_insert_with(|| {
            let mut props = json!({
                "primitive": primitive,
                "executionEnvironment": "unknown",
                "implementationPlatform": "unknown",
                "certificationLevel": ["unknown"],
                "nistQuantumSecurityLevel": nist_level,
            });
            if let Some(p) = props.as_object_mut()
                && primitive == "kem"
            {
                p.insert("cryptoFunctions".into(), json!(["encapsulate", "decapsulate"]));
            }
            let mut c = json!({
                "type": "cryptographic-asset",
                "bom-ref": r,
                "name": name,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": props,
                }
            });
            if let (Some(o), Some(cp)) = (oid, c.pointer_mut("/cryptoProperties"))
                && let Some(m) = cp.as_object_mut()
            {
                m.insert("oid".into(), json!(o));
            }
            c
        });
        r
    }
}

fn level(s: QuantumStatus, strong: u8) -> u8 {
    match s {
        QuantumStatus::QuantumResistant | QuantumStatus::Hybrid => strong,
        QuantumStatus::QuantumWeakened => 1,
        _ => 0,
    }
}

fn group_ref(algs: &mut Algorithms, code: u16) -> Option<String> {
    let g = NamedGroup::by_code(code)?;
    let (primitive, lvl) = if g.is_post_quantum() {
        let l = if g.name.contains("1024") {
            5
        } else if g.name.contains("512") {
            1
        } else {
            3
        };
        ("kem", l)
    } else {
        ("key-agree", 0)
    };
    Some(algs.add(g.name, primitive, lvl, None))
}

fn cipher_name(c: Cipher) -> (&'static str, &'static str) {
    match c {
        Cipher::Aes128Gcm => ("AES-128-GCM", "ae"),
        Cipher::Aes256Gcm => ("AES-256-GCM", "ae"),
        Cipher::Aes128Ccm => ("AES-128-CCM", "ae"),
        Cipher::Aes256Ccm => ("AES-256-CCM", "ae"),
        Cipher::Aes128Ccm8 => ("AES-128-CCM-8", "ae"),
        Cipher::Aes256Ccm8 => ("AES-256-CCM-8", "ae"),
        Cipher::Chacha20Poly1305 => ("ChaCha20-Poly1305", "ae"),
        Cipher::Aes128Cbc => ("AES-128-CBC", "block-cipher"),
        Cipher::Aes256Cbc => ("AES-256-CBC", "block-cipher"),
        Cipher::Camellia128Cbc => ("Camellia-128-CBC", "block-cipher"),
        Cipher::Camellia256Cbc => ("Camellia-256-CBC", "block-cipher"),
        Cipher::SeedCbc => ("SEED-CBC", "block-cipher"),
        Cipher::IdeaCbc => ("IDEA-CBC", "block-cipher"),
        Cipher::TripleDesCbc => ("3DES-EDE-CBC", "block-cipher"),
        Cipher::DesCbc => ("DES-CBC", "block-cipher"),
        Cipher::Des40Cbc => ("DES40-CBC", "block-cipher"),
        Cipher::Rc2Cbc40 => ("RC2-40-CBC", "block-cipher"),
        Cipher::Rc4_128 => ("RC4-128", "stream-cipher"),
        Cipher::Rc4_40 => ("RC4-40", "stream-cipher"),
        Cipher::Null => ("NULL", "other"),
    }
}

fn suite_algorithms(algs: &mut Algorithms, s: &CipherSuite) -> Vec<String> {
    let mut refs = Vec::new();
    let kex = match s.kex {
        Kex::Negotiated => None,
        Kex::Rsa => Some(("RSA-KEX", "pke")),
        Kex::Dhe => Some(("DHE", "key-agree")),
        Kex::Ecdhe => Some(("ECDHE", "key-agree")),
        Kex::Dh => Some(("DH", "key-agree")),
        Kex::Ecdh => Some(("ECDH", "key-agree")),
    };
    if let Some((n, p)) = kex {
        refs.push(algs.add(n, p, 0, None));
    }
    let auth = match s.auth {
        Auth::Negotiated | Auth::Anon => None,
        Auth::Rsa => Some("RSA"),
        Auth::Ecdsa => Some("ECDSA"),
        Auth::Dss => Some("DSA"),
    };
    if let Some(n) = auth {
        refs.push(algs.add(n, "signature", 0, None));
    }
    let (name, primitive) = cipher_name(s.cipher);
    let strong = if name.contains("256") || name.starts_with("ChaCha") {
        5
    } else {
        1
    };
    refs.push(algs.add(name, primitive, level(s.cipher.status(), strong), None));
    refs
}

fn version_label(v: TlsVersion) -> &'static str {
    match v {
        TlsVersion::Ssl3 => "3.0",
        TlsVersion::Tls10 => "1.0",
        TlsVersion::Tls11 => "1.1",
        TlsVersion::Tls12 => "1.2",
        TlsVersion::Tls13 => "1.3",
    }
}

/// Build the CBOM. `serial` is a UUID (without the `urn:uuid:` prefix) and
/// `timestamp` an RFC 3339 time, both supplied by the caller so output is testable.
/// `tls` holds one report per leg. Each leg's protocol entries name the address
/// they were seen on; certificates and algorithms shared by legs appear once.
pub fn cbom(tls: &[TlsReport], ssh: Option<&SshServer>, serial: &str, timestamp: &str) -> Value {
    let mut algs = Algorithms::default();
    let mut components: Vec<Value> = Vec::new();
    let mut dependencies: Vec<Value> = Vec::new();

    let mut seen = std::collections::HashSet::new();
    for r in tls.iter().filter(|r| r.reachable()) {
        let (leg, on) = match (r.family, r.addr) {
            (Some(f), Some(a)) => (
                format!("{}:{}/{}", r.host, r.port, a.ip()),
                format!("{}:{} ({} {})", r.host, r.port, f.label(), a.ip()),
            ),
            _ => (format!("{}:{}", r.host, r.port), format!("{}:{}", r.host, r.port)),
        };
        let group_refs: Vec<String> = r
            .groups
            .iter()
            .filter(|g| g.state.is_some())
            .filter_map(|g| group_ref(&mut algs, g.group))
            .collect();
        let mut cert_refs = Vec::new();
        for c in &r.certificates {
            let cert = &c.cert;
            let sig_ref = algs.add(
                &cert.signature.algorithm,
                "signature",
                level(cert.signature.status, 5),
                Some(&cert.signature.oid),
            );
            let key_alg = algs.add(
                &cert.key.algorithm,
                "signature",
                level(cert.key.status, 5),
                Some(&cert.key.oid),
            );
            let key_ref = format!("crypto/key/{}", cert.sha256);
            let cert_ref = format!("crypto/certificate/{}", cert.sha256);
            if !seen.insert(cert_ref.clone()) {
                cert_refs.push(cert_ref);
                continue;
            }
            let mut key_props = json!({ "type": "public-key", "algorithmRef": key_alg });
            if let (Some(bits), Some(m)) = (cert.key.bits, key_props.as_object_mut()) {
                m.insert("size".into(), json!(bits));
            }
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": key_ref,
                "name": format!("{} public key", cert.key.algorithm),
                "cryptoProperties": { "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": key_props }
            }));
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": cert_ref,
                "name": cert.subject,
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": cert.subject,
                        "issuerName": cert.issuer,
                        "notValidBefore": rfc3339(cert.not_before),
                        "notValidAfter": rfc3339(cert.not_after),
                        "signatureAlgorithmRef": sig_ref,
                        "subjectPublicKeyRef": key_ref,
                        "certificateFormat": "X.509",
                        "certificateExtension": "der"
                    }
                }
            }));
            dependencies.push(json!({ "ref": cert_ref, "dependsOn": [sig_ref, key_ref] }));
            cert_refs.push(cert_ref);
        }

        for v in r
            .versions
            .iter()
            .filter(|v| v.support == VersionSupport::Supported)
        {
            let suites: Vec<Value> = r
                .suites
                .iter()
                .filter(|s| s.version == v.version)
                .flat_map(|s| s.accepted.iter())
                .filter_map(|a| CipherSuite::by_code(a.code))
                .map(|s| {
                    let mut refs = suite_algorithms(&mut algs, s);
                    if s.is_tls13() {
                        refs.extend(group_refs.iter().cloned());
                    }
                    json!({
                        "name": s.name,
                        "algorithms": refs,
                        "identifiers": [format!("0x{:02X}", s.code >> 8), format!("0x{:02X}", s.code & 0xFF)]
                    })
                })
                .collect();
            let proto_ref = format!("crypto/protocol/tls/{leg}/{}", version_label(v.version));
            let mut depends: Vec<String> = suites
                .iter()
                .filter_map(|s| s.get("algorithms").and_then(Value::as_array))
                .flatten()
                .filter_map(|a| a.as_str().map(str::to_owned))
                .collect();
            depends.sort();
            depends.dedup();
            depends.extend(cert_refs.iter().cloned());
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": proto_ref,
                "name": format!("TLS {} on {on}", version_label(v.version)),
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "version": version_label(v.version),
                        "cipherSuites": suites
                    }
                }
            }));
            dependencies.push(json!({ "ref": proto_ref, "dependsOn": depends }));
        }
    }

    if let Some(s) = ssh {
        let mut refs = Vec::new();
        for k in s
            .kexinit
            .kex
            .iter()
            .filter(|k| !qshift_core::ssh::KEX_PSEUDO.contains(&k.as_str()))
        {
            let st = qshift_core::ssh::SshAlgorithm::status_of(qshift_core::ssh::SshKind::Kex, k);
            let primitive = if st == QuantumStatus::Hybrid {
                "kem"
            } else {
                "key-agree"
            };
            refs.push(algs.add(k, primitive, level(st, 3), None));
        }
        for h in &s.kexinit.host_key {
            let st = qshift_core::ssh::SshAlgorithm::status_of(qshift_core::ssh::SshKind::HostKey, h);
            refs.push(algs.add(h, "signature", level(st, 5), None));
        }
        refs.sort();
        refs.dedup();
        let proto_ref = format!("crypto/protocol/ssh/{}", s.addr);
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": proto_ref,
            "name": format!("SSH on {}", s.addr),
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": { "type": "ssh", "version": s.ident.protocol }
            }
        }));
        dependencies.push(json!({ "ref": proto_ref, "dependsOn": refs }));
    }

    components.extend(algs.0.into_values());
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{serial}"),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": { "components": [{
                "type": "application",
                "name": "qshift",
                "version": env!("CARGO_PKG_VERSION"),
                "publisher": "Implemit Pty Ltd"
            }]}
        },
        "components": components,
        "dependencies": dependencies
    })
}

/// Unix seconds as RFC 3339 UTC.
pub fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::{Identification, KexInit};

    fn ssh_sample() -> SshServer {
        let v = |x: &[&str]| x.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        SshServer {
            addr: ([192, 0, 2, 7], 22).into(),
            ident: Identification {
                protocol: "2.0".into(),
                software: "OpenSSH_10.0".into(),
                comments: None,
                pre_banner_lines: 0,
            },
            kexinit: KexInit {
                kex: v(&["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s"]),
                host_key: v(&["ssh-ed25519"]),
                ciphers_c2s: v(&["aes256-gcm@openssh.com"]),
                ciphers_s2c: v(&["aes256-gcm@openssh.com"]),
                macs_c2s: v(&["hmac-sha2-256"]),
                macs_s2c: v(&["hmac-sha2-256"]),
                compression_c2s: v(&["none"]),
                compression_s2c: v(&["none"]),
                first_kex_follows: false,
            },
        }
    }

    #[test]
    fn ssh_cbom_links_protocol_to_algorithms() {
        let s = ssh_sample();
        let bom = cbom(
            &[],
            Some(&s),
            "00000000-0000-4000-8000-000000000000",
            "2026-12-04T00:00:00Z",
        );
        assert_eq!(bom["specVersion"], "1.6");
        let comps = bom["components"].as_array().map_or(0, Vec::len);
        assert_eq!(comps, 4); // protocol + 2 kex + 1 host key; ext-info-s skipped
        let deps = &bom["dependencies"][0]["dependsOn"];
        assert_eq!(deps.as_array().map_or(0, Vec::len), 3);
        // Every reference resolves to a component.
        let refs: Vec<&str> = bom["components"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c["bom-ref"].as_str())
            .collect();
        for d in deps.as_array().into_iter().flatten() {
            assert!(d.as_str().is_some_and(|d| refs.contains(&d)));
        }
        let pq = bom["components"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|c| c["name"] == "mlkem768x25519-sha256");
        assert!(pq.is_some_and(|c| c["cryptoProperties"]["algorithmProperties"]["primitive"] == "kem"));
    }

    fn tls_sample() -> TlsReport {
        use crate::scan::{CertEvidence, GroupEvidence};
        use qshift_core::EvidenceState;
        use qshift_tls::{
            AcceptedSuite, CertSummary, KeyInfo, Preference, SignatureInfo, SuiteScan, VersionResult,
        };
        let accepted = |codes: &[u16]| {
            codes
                .iter()
                .map(|&code| AcceptedSuite {
                    code,
                    key_exchange: None,
                    key_exchange_error: None,
                })
                .collect()
        };
        let version = |version, support| VersionResult {
            version,
            support,
            addr: None,
        };
        TlsReport {
            host: "example.com".into(),
            port: 443,
            starttls: None,
            server_name: Some("example.com".into()),
            addr: None,
            versions: vec![
                version(TlsVersion::Tls13, VersionSupport::Supported),
                version(TlsVersion::Tls12, VersionSupport::Supported),
                version(
                    TlsVersion::Tls11,
                    VersionSupport::Refused(qshift_tls::Refusal::NoAnswer),
                ),
            ],
            suites: vec![
                SuiteScan {
                    version: TlsVersion::Tls13,
                    accepted: accepted(&[0x1302, 0x1301]),
                    preference: Preference::Server,
                    stopped_by: None,
                    chains: Vec::new(),
                },
                SuiteScan {
                    version: TlsVersion::Tls12,
                    accepted: accepted(&[0xC02B, 0xC02F, 0x000A]),
                    preference: Preference::Server,
                    stopped_by: None,
                    chains: Vec::new(),
                },
            ],
            groups: vec![
                GroupEvidence {
                    group: 0x11EC,
                    name: "X25519MLKEM768",
                    state: Some(EvidenceState::Completed),
                    note: None,
                    signature_verified: Some(true),
                },
                GroupEvidence {
                    group: 0x001D,
                    name: "x25519",
                    state: Some(EvidenceState::Completed),
                    note: None,
                    signature_verified: Some(true),
                },
                GroupEvidence {
                    group: 0x0100,
                    name: "ffdhe2048",
                    state: None,
                    note: None,
                    signature_verified: None,
                },
            ],
            certificates: vec![CertEvidence {
                position: 0,
                cert: CertSummary {
                    sha256: "ab".repeat(32),
                    subject: "CN=example.com".into(),
                    issuer: "CN=Example CA".into(),
                    serial: "01".into(),
                    dns_names: vec!["example.com".into()],
                    ip_addresses: Vec::new(),
                    not_before: 1_767_225_600,
                    not_after: 1_798_761_599,
                    self_issued: false,
                    ca: false,
                    key: KeyInfo {
                        algorithm: "ECDSA P-256".into(),
                        oid: "1.2.840.10045.2.1".into(),
                        bits: Some(256),
                        status: QuantumStatus::QuantumVulnerable,
                    },
                    signature: SignatureInfo {
                        algorithm: "ecdsa-with-SHA256".into(),
                        oid: "1.2.840.10045.4.3.2".into(),
                        status: QuantumStatus::QuantumVulnerable,
                    },
                    sct_count: 2,
                },
            }],
            family: None,
            no_route: false,
            chains: Vec::new(),
            errors: Vec::new(),
        }
    }

    /// Every reference in `dependencies` and in crypto properties resolves.
    fn assert_refs_resolve(bom: &Value) {
        let comps = bom["components"].as_array().cloned().unwrap_or_default();
        let refs: Vec<&str> = comps.iter().filter_map(|c| c["bom-ref"].as_str()).collect();
        let mut unique = refs.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), refs.len(), "duplicate bom-ref");
        let mut used: Vec<String> = Vec::new();
        for d in bom["dependencies"].as_array().into_iter().flatten() {
            used.extend(d["ref"].as_str().map(str::to_owned));
            used.extend(
                d["dependsOn"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|x| x.as_str().map(str::to_owned)),
            );
        }
        for c in &comps {
            let cp = &c["cryptoProperties"];
            for p in [
                "/certificateProperties/signatureAlgorithmRef",
                "/certificateProperties/subjectPublicKeyRef",
                "/relatedCryptoMaterialProperties/algorithmRef",
            ] {
                used.extend(cp.pointer(p).and_then(Value::as_str).map(str::to_owned));
            }
            for s in cp
                .pointer("/protocolProperties/cipherSuites")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                used.extend(
                    s["algorithms"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|x| x.as_str().map(str::to_owned)),
                );
            }
        }
        for u in &used {
            assert!(refs.contains(&u.as_str()), "dangling reference {u}");
        }
    }

    #[test]
    fn tls_cbom_is_complete_and_resolves() {
        let r = tls_sample();
        let bom = cbom(
            std::slice::from_ref(&r),
            None,
            "00000000-0000-4000-8000-000000000001",
            "2026-12-04T00:00:00Z",
        );
        assert_refs_resolve(&bom);
        let comps = bom["components"].as_array().cloned().unwrap_or_default();
        let protocols: Vec<&Value> = comps
            .iter()
            .filter(|c| c["cryptoProperties"]["assetType"] == "protocol")
            .collect();
        assert_eq!(protocols.len(), 2); // TLS 1.1 was refused
        let tls13 = protocols
            .iter()
            .find(|p| p["cryptoProperties"]["protocolProperties"]["version"] == "1.3");
        let suites = tls13
            .and_then(|p| {
                p["cryptoProperties"]["protocolProperties"]["cipherSuites"]
                    .as_array()
                    .cloned()
            })
            .unwrap_or_default();
        assert_eq!(suites.len(), 2);
        // TLS 1.3 key exchange comes from the groups, never the suite.
        assert!(
            suites[0]["algorithms"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x == "crypto/algorithm/x25519mlkem768"))
        );
        assert!(
            !comps.iter().any(|c| c["name"] == "ffdhe2048"),
            "an unselected group is not in use"
        );
        assert!(comps.iter().any(|c| c["name"] == "3DES-EDE-CBC"));
        assert_eq!(
            comps
                .iter()
                .filter(|c| c["cryptoProperties"]["assetType"] == "certificate")
                .count(),
            1
        );
        if let Ok(path) = std::env::var("QSHIFT_CBOM_SAMPLE") {
            let ssh = ssh_sample();
            let full = cbom(
                std::slice::from_ref(&r),
                Some(&ssh),
                "00000000-0000-4000-8000-000000000002",
                "2026-12-04T00:00:00Z",
            );
            assert!(std::fs::write(path, full.to_string()).is_ok());
        }
    }

    #[test]
    fn unreachable_tls_adds_nothing() {
        let mut r = tls_sample();
        for v in &mut r.versions {
            v.support = VersionSupport::Refused(qshift_tls::Refusal::NoAnswer);
        }
        let bom = cbom(
            std::slice::from_ref(&r),
            None,
            "00000000-0000-4000-8000-000000000003",
            "2026-12-04T00:00:00Z",
        );
        assert_eq!(bom["components"].as_array().map_or(1, Vec::len), 0);
    }

    #[test]
    fn times() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_798_761_599), "2026-12-31T23:59:59Z");
    }
}
