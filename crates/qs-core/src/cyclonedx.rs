//! CycloneDX versions.
//!
//! CBOMs are built and stored as CycloneDX 1.6, which reports and imports
//! read. [`upgrade_to_1_7`] rewrites one for export as 1.7: the references
//! 1.7 deprecates move into `relatedCryptographicAssets`, IKEv2 transform
//! references become transform objects, and `certificateExtension` becomes
//! `certificateFileExtension`. Parts already in 1.7 form are left as they are.
//! [`crypto_to_1_6`] does the reverse for one entry of an uploaded 1.7 CBOM,
//! so everything stored reads the same way.

use serde_json::{Map, Value, json};

/// The spec versions a CBOM can be exported as.
pub const SPEC_VERSIONS: [&str; 2] = ["1.6", "1.7"];

/// Rewrite a CycloneDX 1.6 CBOM as 1.7, in place.
pub fn upgrade_to_1_7(bom: &mut Value) {
    if let Some(o) = bom.as_object_mut() {
        o.insert("specVersion".to_owned(), json!("1.7"));
    }
    if let Some(components) = bom.get_mut("components").and_then(Value::as_array_mut) {
        for c in components {
            if let Some(cp) = c.get_mut("cryptoProperties").and_then(Value::as_object_mut) {
                upgrade_crypto(cp);
            }
        }
    }
}

fn upgrade_crypto(cp: &mut Map<String, Value>) {
    if let Some(cert) = cp.get_mut("certificateProperties").and_then(Value::as_object_mut) {
        move_refs(
            cert,
            &[
                ("signatureAlgorithmRef", "algorithm"),
                ("subjectPublicKeyRef", "publicKey"),
            ],
        );
        if let Some(ext) = cert.remove("certificateExtension") {
            cert.entry("certificateFileExtension").or_insert(ext);
        }
    }
    if let Some(m) = cp
        .get_mut("relatedCryptoMaterialProperties")
        .and_then(Value::as_object_mut)
    {
        move_refs(m, &[("algorithmRef", "algorithm")]);
    }
    if let Some(p) = cp.get_mut("protocolProperties").and_then(Value::as_object_mut) {
        if let Some(Value::Array(refs)) = p.remove("cryptoRefArray") {
            for r in refs {
                push_related(p, "algorithm", r);
            }
        }
        if let Some(t) = p.get_mut("ikev2TransformTypes").and_then(Value::as_object_mut) {
            for kind in ["encr", "prf", "integ", "ke"] {
                if let Some(Value::Array(list)) = t.get_mut(kind) {
                    for item in list.iter_mut() {
                        if item.is_string() {
                            *item = json!({ "algorithm": item.take() });
                        }
                    }
                }
            }
        }
    }
}

/// Move single references (`key`) into `relatedCryptographicAssets` with `kind`.
fn move_refs(props: &mut Map<String, Value>, keys: &[(&str, &str)]) {
    for (key, kind) in keys {
        if let Some(r) = props.remove(*key) {
            push_related(props, kind, r);
        }
    }
}

/// Add a reference to `relatedCryptographicAssets`, once.
fn push_related(props: &mut Map<String, Value>, kind: &str, r: Value) {
    if !r.is_string() {
        return;
    }
    let entry = props
        .entry("relatedCryptographicAssets")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(list) = entry
        && !list.iter().any(|e| e["ref"] == r)
    {
        list.push(json!({ "type": kind, "ref": r }));
    }
}

/// Fields 1.7 added inside each kind of crypto properties. 1.6 has no place for them.
const ADDED_IN_1_7: [(&str, &[&str]); 4] = [
    ("algorithmProperties", &["algorithmFamily", "ellipticCurve"]),
    (
        "certificateProperties",
        &[
            "serialNumber",
            "certificateFileExtension",
            "fingerprint",
            "certificateState",
            "creationDate",
            "activationDate",
            "deactivationDate",
            "revocationDate",
            "destructionDate",
            "certificateExtensions",
            "relatedCryptographicAssets",
        ],
    ),
    (
        "relatedCryptoMaterialProperties",
        &["fingerprint", "relatedCryptographicAssets"],
    ),
    ("protocolProperties", &["relatedCryptographicAssets"]),
];

/// Rewrite one entry's `cryptoProperties` from CycloneDX 1.7 to 1.6, in place.
/// References move back to the 1.6 fields; fields 1.6 has no place for are
/// dropped. An entry already in 1.6 form is unchanged.
pub fn crypto_to_1_6(cp: &mut Value) {
    let Some(cp) = cp.as_object_mut() else { return };
    if let Some(a) = cp.get_mut("algorithmProperties").and_then(Value::as_object_mut)
        && let Some(curve) = a.get("ellipticCurve").cloned()
    {
        a.entry("curve").or_insert(curve);
    }
    if let Some(cert) = cp.get_mut("certificateProperties").and_then(Value::as_object_mut) {
        for (kind, key) in related_refs(cert) {
            let field = if kind.to_ascii_lowercase().contains("key") {
                "subjectPublicKeyRef"
            } else {
                "signatureAlgorithmRef"
            };
            if !kind.to_ascii_lowercase().contains("private") {
                cert.entry(field).or_insert(Value::String(key));
            }
        }
        if let Some(ext) = cert.get("certificateFileExtension").cloned() {
            cert.entry("certificateExtension").or_insert(ext);
        }
    }
    if let Some(m) = cp
        .get_mut("relatedCryptoMaterialProperties")
        .and_then(Value::as_object_mut)
        && let Some((_, r)) = related_refs(m).into_iter().find(|(k, _)| k == "algorithm")
    {
        m.entry("algorithmRef").or_insert(Value::String(r));
    }
    if let Some(p) = cp.get_mut("protocolProperties").and_then(Value::as_object_mut) {
        let refs: Vec<Value> = related_refs(p)
            .into_iter()
            .map(|(_, r)| Value::String(r))
            .collect();
        if !refs.is_empty() {
            p.entry("cryptoRefArray").or_insert(Value::Array(refs));
        }
        if let Some(t) = p.get_mut("ikev2TransformTypes").and_then(Value::as_object_mut) {
            for list in t.values_mut().filter_map(Value::as_array_mut) {
                list.retain_mut(|item| {
                    if let Some(r) = item.get("algorithm").filter(|r| r.is_string()).cloned() {
                        *item = r;
                    }
                    item.is_string()
                });
            }
        }
    }
    for (kind, added) in ADDED_IN_1_7 {
        if let Some(props) = cp.get_mut(kind).and_then(Value::as_object_mut) {
            for key in added {
                props.remove(*key);
            }
        }
    }
}

/// `(type, ref)` of each entry in `relatedCryptographicAssets`.
fn related_refs(props: &Map<String, Value>) -> Vec<(String, String)> {
    props
        .get("relatedCryptographicAssets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| {
            Some((
                e["type"].as_str().unwrap_or_default().to_owned(),
                e["ref"].as_str()?.to_owned(),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                { "type": "cryptographic-asset", "bom-ref": "cert", "name": "c",
                  "cryptoProperties": { "assetType": "certificate", "certificateProperties": {
                      "subjectName": "CN=a", "signatureAlgorithmRef": "alg/sig",
                      "subjectPublicKeyRef": "key", "certificateFormat": "X.509",
                      "certificateExtension": "der" } } },
                { "type": "cryptographic-asset", "bom-ref": "key", "name": "k",
                  "cryptoProperties": { "assetType": "related-crypto-material",
                      "relatedCryptoMaterialProperties": { "type": "public-key", "algorithmRef": "alg/rsa", "size": 2048 } } },
                { "type": "cryptographic-asset", "bom-ref": "ike", "name": "i",
                  "cryptoProperties": { "assetType": "protocol", "protocolProperties": {
                      "type": "ike", "version": "2",
                      "ikev2TransformTypes": { "encr": ["alg/aes"], "prf": [], "integ": ["alg/sha"], "ke": ["alg/dh"] } } } }
            ]
        })
    }

    #[test]
    fn deprecated_references_move_to_related_assets() {
        let mut bom = sample();
        upgrade_to_1_7(&mut bom);
        assert_eq!(bom["specVersion"], "1.7");
        let cert = &bom["components"][0]["cryptoProperties"]["certificateProperties"];
        assert_eq!(
            cert["relatedCryptographicAssets"],
            json!([{ "type": "algorithm", "ref": "alg/sig" }, { "type": "publicKey", "ref": "key" }])
        );
        assert!(cert.get("signatureAlgorithmRef").is_none() && cert.get("subjectPublicKeyRef").is_none());
        assert_eq!(cert["certificateFileExtension"], "der");
        assert!(cert.get("certificateExtension").is_none());
        let key = &bom["components"][1]["cryptoProperties"]["relatedCryptoMaterialProperties"];
        assert_eq!(
            key["relatedCryptographicAssets"],
            json!([{ "type": "algorithm", "ref": "alg/rsa" }])
        );
        assert_eq!(key["size"], 2048);
        let ike = &bom["components"][2]["cryptoProperties"]["protocolProperties"]["ikev2TransformTypes"];
        assert_eq!(ike["encr"], json!([{ "algorithm": "alg/aes" }]));
        assert_eq!(ike["ke"], json!([{ "algorithm": "alg/dh" }]));
    }

    #[test]
    fn a_1_7_entry_reads_back_as_1_6() {
        let original = sample();
        let mut bom = original.clone();
        upgrade_to_1_7(&mut bom);
        for (i, c) in bom["components"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let mut cp = c["cryptoProperties"].clone();
            crypto_to_1_6(&mut cp);
            assert_eq!(cp, original["components"][i]["cryptoProperties"], "entry {i}");
        }
        // Fields 1.6 has no place for are dropped.
        let mut cp = json!({ "assetType": "certificate", "certificateProperties": {
            "subjectName": "CN=a", "serialNumber": "01", "certificateState": [] } });
        crypto_to_1_6(&mut cp);
        assert_eq!(cp["certificateProperties"], json!({ "subjectName": "CN=a" }));
    }

    #[test]
    fn upgrading_twice_changes_nothing_more() {
        let mut once = sample();
        upgrade_to_1_7(&mut once);
        let mut twice = once.clone();
        upgrade_to_1_7(&mut twice);
        assert_eq!(once, twice);
    }
}
