//! CycloneDX 1.6 CBOM from scan evidence.
//!
//! Each tested leg becomes a `protocol` asset whose cipher suites reference
//! `algorithm` assets by `bom-ref`; certificates reference their signature
//! algorithm and public key. Relationships are also written to `dependencies`
//! so consumers that ignore crypto references still see them.

use std::collections::BTreeMap;

use clarypt_core::{Auth, Cipher, CipherSuite, Kex, NamedGroup, QuantumStatus, TlsVersion};
use clarypt_tls::VersionSupport;
use clarypt_tls::cert::CertSummary;
use serde_json::{Value, json};

use crate::dnssec::DnssecPosture;
use crate::ike::{Algorithm as IkeAlgorithm, IkeReport, Kind};
use crate::oidc::OidcPosture;
use crate::saml::SamlMetadata;
use crate::scan::TlsReport;
use crate::ssh::SshServer;

/// Algorithm assets, keyed by bom-ref so each appears once.
#[derive(Debug, Default)]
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

/// NIST quantum security level for an algorithm: `strong` when it resists a
/// quantum attacker, 1 when weakened, else 0.
pub fn nist_level(s: QuantumStatus, strong: u8) -> u8 {
    level(s, strong)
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

/// A CBOM under construction. Each source adds its assets; algorithms,
/// keys and certificates shared between sources appear once.
#[derive(Debug, Default)]
pub struct Bom {
    algs: Algorithms,
    components: Vec<Value>,
    dependencies: Vec<Value>,
    seen: std::collections::HashSet<String>,
}

impl Bom {
    pub fn new() -> Self {
        Self::default()
    }

    /// An algorithm asset, added once. Returns its bom-ref.
    pub fn algorithm(&mut self, name: &str, primitive: &str, nist_level: u8, oid: Option<&str>) -> String {
        self.algs.add(name, primitive, nist_level, oid)
    }

    /// A certificate with its public key and algorithms, each added once.
    /// Returns the certificate's bom-ref.
    pub fn certificate(&mut self, cert: &CertSummary) -> String {
        let cert_ref = format!("crypto/certificate/{}", cert.sha256);
        if !self.seen.insert(cert_ref.clone()) {
            return cert_ref;
        }
        let sig_ref = self.algs.add(
            &cert.signature.algorithm,
            "signature",
            level(cert.signature.status, 5),
            Some(&cert.signature.oid),
        );
        let key_alg = self.algs.add(
            &cert.key.algorithm,
            "signature",
            level(cert.key.status, 5),
            Some(&cert.key.oid),
        );
        let key_ref = format!("crypto/key/{}", cert.sha256);
        let mut key_props = json!({ "type": "public-key", "algorithmRef": key_alg });
        if let (Some(bits), Some(m)) = (cert.key.bits, key_props.as_object_mut()) {
            m.insert("size".into(), json!(bits));
        }
        self.components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": key_ref,
            "name": format!("{} public key", cert.key.algorithm),
            "cryptoProperties": { "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": key_props }
        }));
        self.components.push(json!({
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
        self.dependencies
            .push(json!({ "ref": cert_ref, "dependsOn": [sig_ref, key_ref] }));
        cert_ref
    }

    /// Any other component, and the bom-refs it depends on.
    pub fn push(&mut self, component: Value, depends: Vec<String>) {
        if let Some(r) = component.get("bom-ref").and_then(Value::as_str)
            && !depends.is_empty()
        {
            self.dependencies.push(json!({ "ref": r, "dependsOn": depends }));
        }
        self.components.push(component);
    }

    /// Record a place an asset was found (`evidence.occurrences`).
    pub fn occurrence(&mut self, bom_ref: &str, location: &str) {
        self.found(bom_ref, json!({ "location": location }));
    }

    /// Record a line in a file where an asset is used, and the rule or
    /// reason that found it.
    pub fn occurrence_at(&mut self, bom_ref: &str, location: &str, line: usize, context: &str) {
        self.found(
            bom_ref,
            json!({ "location": location, "line": line, "additionalContext": context }),
        );
    }

    /// Record where an asset is, and the rule or reason that found it there.
    pub fn occurrence_for(&mut self, bom_ref: &str, location: &str, context: &str) {
        self.found(
            bom_ref,
            json!({ "location": location, "additionalContext": context }),
        );
    }

    /// Add a property to a component, once.
    pub fn property(&mut self, bom_ref: &str, name: &str, value: &str) {
        let Some(component) = self
            .components
            .iter_mut()
            .find(|c| c.get("bom-ref").and_then(Value::as_str) == Some(bom_ref))
        else {
            return;
        };
        let p = json!({ "name": name, "value": value });
        match component.get_mut("properties").and_then(Value::as_array_mut) {
            Some(list) if !list.contains(&p) => list.push(p),
            Some(_) => {}
            None => {
                if let Some(m) = component.as_object_mut() {
                    m.insert("properties".into(), json!([p]));
                }
            }
        }
    }

    fn found(&mut self, bom_ref: &str, found: Value) {
        let component = match self
            .components
            .iter_mut()
            .find(|c| c.get("bom-ref").and_then(Value::as_str) == Some(bom_ref))
        {
            Some(c) => c,
            None => match self.algs.0.get_mut(bom_ref) {
                Some(c) => c,
                None => return,
            },
        };
        match component
            .pointer_mut("/evidence/occurrences")
            .and_then(Value::as_array_mut)
        {
            Some(list) if !list.contains(&found) => list.push(found),
            Some(_) => {}
            None => {
                if let Some(m) = component.as_object_mut() {
                    m.insert("evidence".into(), json!({ "occurrences": [found] }));
                }
            }
        }
    }

    /// One report per leg. Each leg's protocol entries name the address they
    /// were seen on.
    pub fn tls(&mut self, tls: &[TlsReport]) {
        for r in tls.iter().filter(|r| r.reachable()) {
            let cert_refs: Vec<String> = r.certificates.iter().map(|c| self.certificate(&c.cert)).collect();
            let Self {
                algs,
                components,
                dependencies,
                ..
            } = self;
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
                .filter_map(|g| group_ref(algs, g.group))
                .collect();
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
                        let mut refs = suite_algorithms(algs, s);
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
    }

    pub fn ssh(&mut self, s: &SshServer) {
        let Self {
            algs,
            components,
            dependencies,
            ..
        } = self;
        let mut refs = Vec::new();
        for k in s
            .kexinit
            .kex
            .iter()
            .filter(|k| !clarypt_core::ssh::KEX_PSEUDO.contains(&k.as_str()))
        {
            let st = clarypt_core::ssh::SshAlgorithm::status_of(clarypt_core::ssh::SshKind::Kex, k);
            let primitive = if st == QuantumStatus::Hybrid {
                "kem"
            } else {
                "key-agree"
            };
            refs.push(algs.add(k, primitive, level(st, 3), None));
        }
        for h in &s.kexinit.host_key {
            let st = clarypt_core::ssh::SshAlgorithm::status_of(clarypt_core::ssh::SshKind::HostKey, h);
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

    /// The transforms an IKEv2 gateway accepted, as one protocol asset.
    pub fn ike(&mut self, r: &IkeReport) {
        if !r.answered {
            return;
        }
        let (leg, on) = match r.address {
            Some(a) => (
                format!("{}:{}/{}", r.host, r.port, a.ip()),
                format!("{}:{} ({})", r.host, r.port, a.ip()),
            ),
            None => (format!("{}:{}", r.host, r.port), format!("{}:{}", r.host, r.port)),
        };
        let mut refs = |kinds: &[Kind]| -> Vec<String> {
            kinds
                .iter()
                .flat_map(|k| r.accepted(*k))
                .map(|a| {
                    let (name, primitive, lvl) = ike_algorithm(a);
                    self.algs.add(name, primitive, lvl, None)
                })
                .collect()
        };
        let encr = refs(&[Kind::Encryption]);
        let prf = refs(&[Kind::Prf]);
        let integ = refs(&[Kind::Integrity]);
        let ke = refs(&[Kind::KeyExchange, Kind::AdditionalKeyExchange]);
        let mut depends: Vec<String> = encr
            .iter()
            .chain(&prf)
            .chain(&integ)
            .chain(&ke)
            .cloned()
            .collect();
        depends.sort();
        depends.dedup();
        let proto_ref = format!("crypto/protocol/ike/{leg}");
        self.components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": proto_ref,
            "name": format!("IKEv2 on {on}"),
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "ike",
                    "version": "2",
                    "ikev2TransformTypes": { "encr": encr, "prf": prf, "integ": integ, "ke": ke }
                }
            }
        }));
        self.dependencies
            .push(json!({ "ref": proto_ref, "dependsOn": depends }));
    }

    /// A zone's DNSKEYs, with the digest algorithms of the DS records that name them.
    pub fn dnssec(&mut self, p: &DnssecPosture) {
        let Some(zone) = p.zone.as_deref() else {
            return;
        };
        for k in p.keys.iter().filter(|k| !k.revoked) {
            let alg = self.algs.add(k.algorithm_name, "signature", 0, None);
            let key_ref = format!("crypto/key/dnskey/{zone}/{}/{}", k.algorithm, k.key_tag);
            if !self.seen.insert(key_ref.clone()) {
                continue;
            }
            let mut depends = vec![alg.clone()];
            for d in
                p.ds.iter()
                    .filter(|d| d.key_tag == k.key_tag && d.algorithm == k.algorithm)
            {
                let lvl = match d.digest_type {
                    2 => 2,
                    4 => 4,
                    _ => 0,
                };
                depends.push(self.algs.add(d.digest_name, "hash", lvl, None));
            }
            depends.sort();
            depends.dedup();
            self.key(
                &key_ref,
                &format!("DNSKEY {} {} for {zone}", k.role, k.key_tag),
                &alg,
                k.bits.map(u64::from),
                None,
            );
            self.dependencies
                .push(json!({ "ref": key_ref, "dependsOn": depends }));
        }
    }

    /// The keys an OpenID provider publishes. Publication does not show which
    /// one signs today, so no key is marked active.
    pub fn oidc(&mut self, p: &OidcPosture) {
        let source = p
            .jwks_uri
            .as_deref()
            .or(p.issuer.as_deref())
            .unwrap_or("jwks")
            .to_owned();
        for (i, k) in p.keys.iter().enumerate() {
            let name = if k.algorithm.starts_with("RSA-") {
                "RSA"
            } else {
                k.algorithm.as_str()
            };
            let primitive = match (k.purpose.as_deref(), k.kty.as_str()) {
                (Some("enc"), "RSA") => "pke",
                (Some("enc"), _) => "key-agree",
                _ => "signature",
            };
            let alg = self
                .algs
                .add(name, primitive, level(k.status, pq_level(name)), None);
            let id = k.kid.clone().unwrap_or_else(|| i.to_string());
            let key_ref = format!("crypto/key/jwk/{source}/{id}");
            if !self.seen.insert(key_ref.clone()) {
                continue;
            }
            self.key(
                &key_ref,
                &format!("JWK {}", k.label()),
                &alg,
                k.bits.map(u64::from),
                k.cert.as_ref().map(|c| c.not_after),
            );
            self.dependencies
                .push(json!({ "ref": key_ref, "dependsOn": [alg] }));
        }
    }

    /// The certificates in a SAML metadata document.
    pub fn saml(&mut self, m: &SamlMetadata) {
        for k in &m.keys {
            let alg = self.algs.add(
                &k.algorithm,
                "signature",
                level(k.status, pq_level(&k.algorithm)),
                None,
            );
            let key_ref = format!("crypto/key/{}", k.sha256);
            let cert_ref = format!("crypto/certificate/{}", k.sha256);
            if !self.seen.insert(cert_ref.clone()) {
                continue;
            }
            self.key(
                &key_ref,
                &format!("{} public key", k.algorithm),
                &alg,
                k.bits.and_then(|b| u64::try_from(b).ok()),
                None,
            );
            self.components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": cert_ref,
                "name": k.subject,
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": k.subject,
                        "notValidAfter": rfc3339(k.not_after),
                        "subjectPublicKeyRef": key_ref,
                        "certificateFormat": "X.509",
                        "certificateExtension": "der"
                    }
                }
            }));
            self.dependencies
                .push(json!({ "ref": cert_ref, "dependsOn": [key_ref] }));
        }
    }

    /// A public key asset.
    fn key(&mut self, key_ref: &str, name: &str, alg: &str, bits: Option<u64>, expires: Option<i64>) {
        let mut props = json!({ "type": "public-key", "algorithmRef": alg });
        if let Some(m) = props.as_object_mut() {
            if let Some(b) = bits {
                m.insert("size".into(), json!(b));
            }
            if let Some(t) = expires {
                m.insert("expirationDate".into(), json!(rfc3339(t)));
            }
        }
        self.components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": key_ref,
            "name": name,
            "cryptoProperties": { "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": props }
        }));
    }

    /// `serial` is a UUID (without the `urn:uuid:` prefix) and `timestamp` an
    /// RFC 3339 time, both supplied by the caller so output is testable.
    pub fn finish(self, serial: &str, timestamp: &str) -> Value {
        let Self {
            algs,
            mut components,
            dependencies,
            ..
        } = self;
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
                    "name": "clarypt",
                    "version": env!("CARGO_PKG_VERSION"),
                    "publisher": "Implemit Pty Ltd"
                }]}
            },
            "components": components,
            "dependencies": dependencies
        })
    }
}

/// NIST category of a post-quantum algorithm named like ML-DSA-65 or ML-KEM-768.
fn pq_level(name: &str) -> u8 {
    if name.contains("87") || name.contains("1024") {
        5
    } else if name.contains("65") || name.contains("768") {
        3
    } else if name.contains("44") {
        2
    } else {
        1
    }
}

/// CBOM name, primitive and NIST level of an IKE transform, using the TLS
/// names where the algorithm is the same so the two share one asset.
fn ike_algorithm(a: &IkeAlgorithm) -> (&'static str, &'static str, u8) {
    match (a.kind, a.id, a.key_bits) {
        (Kind::Encryption, 2, _) => ("DES-CBC", "block-cipher", 0),
        (Kind::Encryption, 3, _) => ("3DES-EDE-CBC", "block-cipher", 0),
        (Kind::Encryption, 12, Some(128)) => ("AES-128-CBC", "block-cipher", 1),
        (Kind::Encryption, 12, _) => ("AES-256-CBC", "block-cipher", 5),
        (Kind::Encryption, 20, Some(128)) => ("AES-128-GCM", "ae", 1),
        (Kind::Encryption, 20, _) => ("AES-256-GCM", "ae", 5),
        (Kind::Encryption, 28, _) => ("ChaCha20-Poly1305", "ae", 5),
        (Kind::Prf | Kind::Integrity, 5 | 12, _) => (a.name, "mac", 2),
        (Kind::Prf | Kind::Integrity, 6 | 13, _) => (a.name, "mac", 4),
        (Kind::Prf | Kind::Integrity, 7 | 14, _) => (a.name, "mac", 5),
        (Kind::Prf | Kind::Integrity, _, _) => (a.name, "mac", 0),
        (Kind::KeyExchange, 19, _) => ("secp256r1", "key-agree", 0),
        (Kind::KeyExchange, 20, _) => ("secp384r1", "key-agree", 0),
        (Kind::KeyExchange, 21, _) => ("secp521r1", "key-agree", 0),
        (Kind::KeyExchange, 31, _) => ("x25519", "key-agree", 0),
        (Kind::KeyExchange, 32, _) => ("x448", "key-agree", 0),
        (Kind::KeyExchange, _, _) => (a.name, "key-agree", 0),
        (Kind::AdditionalKeyExchange, _, _) => (a.name, "kem", pq_level(a.name)),
        (Kind::Encryption, _, _) => (a.name, "block-cipher", 0),
    }
}

/// The CBOM for one host's TLS legs and, optionally, its SSH server.
pub fn cbom(tls: &[TlsReport], ssh: Option<&SshServer>, serial: &str, timestamp: &str) -> Value {
    let mut b = Bom::new();
    b.tls(tls);
    if let Some(s) = ssh {
        b.ssh(s);
    }
    b.finish(serial, timestamp)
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
        use clarypt_core::EvidenceState;
        use clarypt_tls::{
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
                    VersionSupport::Refused(clarypt_tls::Refusal::NoAnswer),
                ),
            ],
            suites: vec![
                SuiteScan {
                    version: TlsVersion::Tls13,
                    accepted: accepted(&[0x1302, 0x1301]),
                    preference: Preference::Server,
                    stopped_by: None,
                    chains: Vec::new(),
                    certificate_request: None,
                },
                SuiteScan {
                    version: TlsVersion::Tls12,
                    accepted: accepted(&[0xC02B, 0xC02F, 0x000A]),
                    preference: Preference::Server,
                    stopped_by: None,
                    chains: Vec::new(),
                    certificate_request: None,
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
            client_auth: Vec::new(),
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
            for t in ["encr", "prf", "integ", "ke"] {
                used.extend(
                    cp.pointer(&format!("/protocolProperties/ikev2TransformTypes/{t}"))
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(|x| x.as_str().map(str::to_owned)),
                );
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
        if let Ok(path) = std::env::var("CLARYPT_CBOM_SAMPLE") {
            // Every source, for the CycloneDX schema check in CI.
            let mut b = Bom::new();
            b.tls(std::slice::from_ref(&r));
            b.ssh(&ssh_sample());
            b.ike(&ike_sample());
            b.dnssec(&dnssec_sample());
            b.oidc(&oidc_sample());
            b.saml(&saml_sample());
            let full = b.finish("00000000-0000-4000-8000-000000000002", "2026-12-04T00:00:00Z");
            assert_refs_resolve(&full);
            assert!(std::fs::write(path, full.to_string()).is_ok());
            // The same, as `--cbom-spec 1.7` writes it.
            if let Ok(path) = std::env::var("CLARYPT_CBOM17_SAMPLE") {
                let mut v17 = full;
                clarypt_core::cyclonedx::upgrade_to_1_7(&mut v17);
                assert!(std::fs::write(path, v17.to_string()).is_ok());
            }
        }
    }

    fn ike_sample() -> IkeReport {
        use crate::ike::{AlgorithmResult, ENCRYPTION, GROUPS, ML_KEM, Outcome, PRFS};
        let accepted = |a: IkeAlgorithm| AlgorithmResult {
            algorithm: a,
            outcome: Outcome::Accepted,
        };
        IkeReport {
            host: "vpn.example.com".to_owned(),
            port: 500,
            address: "192.0.2.7:500".parse().ok(),
            answered: true,
            chosen: Vec::new(),
            signature_hashes: Vec::new(),
            intermediate: true,
            results: vec![
                accepted(ENCRYPTION[5]),
                accepted(ENCRYPTION[1]),
                accepted(PRFS[3]),
                accepted(GROUPS[12]),
                accepted(ML_KEM[1]),
                AlgorithmResult {
                    algorithm: GROUPS[1],
                    outcome: Outcome::Refused,
                },
            ],
            errors: Vec::new(),
        }
    }

    fn dnssec_sample() -> DnssecPosture {
        use crate::dnssec::{DsView, KeyView, ZoneState};
        let key = |role, key_tag, bits| KeyView {
            role,
            key_tag,
            algorithm: 8,
            algorithm_name: "RSASHA256",
            bits,
            revoked: false,
        };
        DnssecPosture {
            domain: "example.com".to_owned(),
            zone: Some("example.com".to_owned()),
            state: ZoneState::Validated,
            keys: vec![key("KSK", 100, Some(2048)), key("ZSK", 200, Some(1024))],
            ds: vec![DsView {
                key_tag: 100,
                algorithm: 8,
                algorithm_name: "RSASHA256",
                digest_type: 1,
                digest_name: "SHA-1",
            }],
            errors: Vec::new(),
        }
    }

    fn oidc_sample() -> OidcPosture {
        use crate::oidc::{JwkCert, JwkView};
        let jwk = |kid: &str, kty: &str, algorithm: &str, bits, status| JwkView {
            kid: Some(kid.to_owned()),
            kty: kty.to_owned(),
            alg: None,
            purpose: Some("sig".to_owned()),
            key_ops: Vec::new(),
            algorithm: algorithm.to_owned(),
            bits,
            status,
            private_members: Vec::new(),
            cert: Some(JwkCert {
                subject: "CN=idp".to_owned(),
                not_after: 1_800_000_000,
            }),
            active_use: "unknown",
        };
        OidcPosture {
            issuer: Some("https://idp.example.com".to_owned()),
            discovery_url: None,
            discovery: None,
            jwks_uri: Some("https://idp.example.com/jwks".to_owned()),
            jwks_read: true,
            keys: vec![
                jwk(
                    "a",
                    "RSA",
                    "RSA-2048",
                    Some(2048),
                    QuantumStatus::QuantumVulnerable,
                ),
                jwk("b", "AKP", "ML-DSA-65", None, QuantumStatus::QuantumResistant),
            ],
            errors: Vec::new(),
        }
    }

    fn saml_sample() -> SamlMetadata {
        use crate::saml::SamlKey;
        SamlMetadata {
            entities: vec!["https://idp.example.com".to_owned()],
            keys: vec![SamlKey {
                entity_id: "https://idp.example.com".to_owned(),
                role: "IDPSSODescriptor".to_owned(),
                purpose: "signing".to_owned(),
                subject: "CN=idp.example.com".to_owned(),
                algorithm: "RSA".to_owned(),
                bits: Some(2048),
                status: QuantumStatus::QuantumVulnerable,
                not_after: 1_800_000_000,
                sha256: "cd".repeat(32),
                active_use: "unknown",
            }],
            signature_methods: Vec::new(),
            digest_methods: Vec::new(),
            valid_until: None,
            unreadable: Vec::new(),
        }
    }

    #[test]
    fn every_source_lands_in_one_bom() {
        let mut b = Bom::new();
        b.tls(&[tls_sample()]);
        b.ike(&ike_sample());
        b.dnssec(&dnssec_sample());
        b.oidc(&oidc_sample());
        b.saml(&saml_sample());
        // A second read of the same metadata adds nothing.
        b.saml(&saml_sample());
        let bom = b.finish("00000000-0000-4000-8000-000000000004", "2026-12-04T00:00:00Z");
        assert_refs_resolve(&bom);
        let comps = bom["components"].as_array().cloned().unwrap_or_default();
        let named = |n: &str| comps.iter().filter(|c| c["name"] == n).count();

        let ike = comps
            .iter()
            .find(|c| c["cryptoProperties"]["protocolProperties"]["type"] == "ike");
        let t = ike.map(|c| c["cryptoProperties"]["protocolProperties"]["ikev2TransformTypes"].clone());
        assert_eq!(
            t,
            Some(json!({
                "encr": ["crypto/algorithm/aes-256-gcm", "crypto/algorithm/3des-ede-cbc"],
                "prf": ["crypto/algorithm/hmac-sha2-384"],
                "integ": [],
                "ke": ["crypto/algorithm/x25519", "crypto/algorithm/ml-kem-768"]
            }))
        );
        // IKE and TLS name AES-256-GCM, x25519 and 3DES the same way, so each is one asset.
        assert_eq!(named("AES-256-GCM"), 1);
        assert_eq!(named("x25519"), 1);
        assert_eq!(named("ML-KEM-768"), 1);
        assert_eq!(named("MODP-1024"), 0, "refused groups are not in use");

        assert_eq!(named("DNSKEY KSK 100 for example.com"), 1);
        assert_eq!(named("DNSKEY ZSK 200 for example.com"), 1);
        assert_eq!(named("SHA-1"), 1);
        let ml_dsa = comps.iter().find(|c| c["name"] == "ML-DSA-65");
        assert_eq!(
            ml_dsa.map(|c| c["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"].clone()),
            Some(json!(3))
        );
        assert_eq!(named("CN=idp.example.com"), 1);
        // The same certificate seen over TLS and in metadata is one asset.
        let mut again = saml_sample();
        if let Some(k) = again.keys.first_mut() {
            k.sha256 = "ab".repeat(32);
        }
        let mut b = Bom::new();
        b.tls(&[tls_sample()]);
        let before = b.components.len();
        b.saml(&again);
        assert_eq!(b.components.len(), before);
        assert!(
            comps
                .iter()
                .all(|c| c["cryptoProperties"]["relatedCryptoMaterialProperties"]["state"].is_null()),
            "published keys are never marked active"
        );
    }

    #[test]
    fn unreachable_tls_adds_nothing() {
        let mut r = tls_sample();
        for v in &mut r.versions {
            v.support = VersionSupport::Refused(clarypt_tls::Refusal::NoAnswer);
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
