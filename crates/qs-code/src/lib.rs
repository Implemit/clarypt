//! Cryptography used in source code: which algorithms a codebase calls, and
//! where, from YAML rule packs matched against syntax trees.
//!
//! Files are read and parsed, never built or run: no build scripts, hooks or
//! package managers. Private keys pasted into source or kept beside it are
//! reported by their PEM label and location only; nothing from the key body is
//! kept. Languages: Java, C#, Go, Python, JavaScript and TypeScript.
//!
//! Lock files and manifests (npm, PyPI, Go, Cargo, Maven, Gradle, NuGet) are
//! read for the cryptography libraries in [`LIBRARIES`], with the version,
//! where it is used, and whether that version offers post-quantum algorithms.

mod deps;
mod names;
mod rules;
mod walk;

use std::collections::BTreeMap;
use std::path::Path;

use clarypt_net::cbom::Bom;
use serde::Serialize;
use serde_json::{Value, json};

pub use clarypt_net::cbom::rfc3339;
pub use deps::{Dependency, Ecosystem, LIBRARIES, Library, Offers, PqState, Provenance, Scope};
pub use names::{Alg, Context};
pub use rules::{Rules, RulesError};
pub use walk::{Limits, display_path};

/// One call to an algorithm, at one place in the code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Use {
    pub algorithm: &'static str,
    pub primitive: &'static str,
    /// NIST quantum security level; 0 for algorithms to replace.
    pub level: u8,
    /// Where, as `path:line` under the root as given (home folders as `~`).
    pub path: String,
    pub line: usize,
    pub language: &'static str,
    /// The rule that matched, such as `java-signature`.
    pub rule: String,
}

/// A private key in a source file or a key file beside the code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyInCode {
    pub path: String,
    pub line: usize,
    /// The PEM label, such as `RSA PRIVATE KEY`.
    pub label: String,
}

impl KeyInCode {
    /// The algorithm the label names, when it names one.
    pub fn algorithm(&self) -> Option<&'static str> {
        match self.label.split_whitespace().next() {
            Some("RSA") => Some("RSA"),
            Some("EC") => Some("EC"),
            Some("DSA") => Some("DSA"),
            _ => None,
        }
    }
}

/// What was looked at, so a short list is not read as clean code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Coverage {
    pub roots: Vec<String>,
    pub missing_roots: Vec<String>,
    /// Source and key files found.
    pub files_seen: u64,
    pub files_read: u64,
    pub too_large: u64,
    pub unreadable: u64,
    /// Source files parsed, by language.
    pub languages: BTreeMap<&'static str, u64>,
    /// Lock files and manifests read.
    pub manifests_read: u64,
    pub limit_reached: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CodeScan {
    pub uses: Vec<Use>,
    pub keys: Vec<KeyInCode>,
    /// Known cryptography libraries in lock files and manifests.
    pub dependencies: Vec<Dependency>,
    pub coverage: Coverage,
}

/// Scan folders of code with the built-in rule packs.
pub fn scan(roots: &[&Path], limits: &Limits) -> Result<CodeScan, RulesError> {
    let rules = Rules::builtin()?;
    Ok(walk::scan(&rules, roots, limits))
}

/// Add what the scan found to a CBOM under construction: each algorithm once,
/// with every place it is used in `evidence.occurrences`.
pub fn add_to(bom: &mut Bom, scan: &CodeScan) {
    for u in &scan.uses {
        let r = bom.algorithm(u.algorithm, u.primitive, u.level, None);
        bom.occurrence_at(&r, &u.path, u.line, &u.rule);
    }
    for k in &scan.keys {
        let mut props = json!({ "type": "private-key" });
        let mut depends = Vec::new();
        if let (Some(alg), Some(m)) = (k.algorithm(), props.as_object_mut()) {
            let r = bom.algorithm(alg, "signature", 0, None);
            m.insert("algorithmRef".into(), json!(r));
            depends.push(r);
        }
        bom.push(
            json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("crypto/key/code/{}:{}", k.path, k.line),
                "name": "Private key in code",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": props
                },
                "evidence": { "occurrences": [{ "location": k.path, "line": k.line }] }
            }),
            depends,
        );
    }
    for d in &scan.dependencies {
        bom.push(library(d), Vec::new());
    }
}

/// A library as a CycloneDX component.
fn library(d: &Dependency) -> Value {
    let p = |name: &str, value: &str| json!({ "name": name, "value": value });
    let mut props = vec![
        p("clarypt:dependency-scope", d.scope.as_str()),
        p("clarypt:provenance", d.provenance.as_str()),
        p("clarypt:pqc", d.state.as_str()),
        p("clarypt:pqc-note", d.note),
        p("clarypt:pqc-source", d.source),
    ];
    if let Some(from) = d.pq_from {
        props.push(p("clarypt:pqc-from", from));
    }
    let mut place = json!({ "location": d.path });
    if let (Some(line), Some(m)) = (d.line, place.as_object_mut()) {
        m.insert("line".into(), json!(line));
    }
    let purl = d.purl();
    let mut c = json!({
        "type": if d.name == "go" || d.name == ".net" { "platform" } else { "library" },
        "bom-ref": format!("lib/{purl}/{}", d.path),
        "name": d.name,
        "purl": purl,
        "evidence": { "occurrences": [place] },
        "properties": props
    });
    if let Some(m) = c.as_object_mut() {
        if let Some(v) = &d.version {
            m.insert("version".into(), json!(v));
        }
        match d.scope {
            Scope::Prod => {
                m.insert("scope".into(), json!("required"));
            }
            Scope::Dev | Scope::Test => {
                m.insert("scope".into(), json!("excluded"));
            }
            Scope::Unknown => {}
        }
    }
    c
}

/// What the walk covered, as CBOM metadata properties.
pub fn properties(c: &Coverage) -> Vec<Value> {
    let n = |name: &str, v: u64| json!({ "name": name, "value": v.to_string() });
    let mut out = vec![
        n("clarypt:code-files-seen", c.files_seen),
        n("clarypt:code-files-read", c.files_read),
        n("clarypt:code-too-large", c.too_large),
        n("clarypt:code-unreadable", c.unreadable),
        n("clarypt:code-manifests-read", c.manifests_read),
        json!({ "name": "clarypt:code-limit-reached", "value": if c.limit_reached { "yes" } else { "no" } }),
        json!({ "name": "clarypt:code-roots", "value": c.roots.join("\n") }),
        json!({ "name": "clarypt:code-missing-roots", "value": c.missing_roots.join("\n") }),
    ];
    out.extend(
        c.languages
            .iter()
            .map(|(l, v)| n(&format!("clarypt:code-files-{l}"), *v)),
    );
    out
}

/// The scan as a CycloneDX 1.6 CBOM. `serial` is a UUID and `timestamp` an
/// RFC 3339 time, from the caller.
pub fn cbom(scan: &CodeScan, serial: &str, timestamp: &str) -> Value {
    let mut bom = Bom::new();
    add_to(&mut bom, scan);
    let mut doc = bom.finish(serial, timestamp);
    if let Some(meta) = doc["metadata"].as_object_mut() {
        meta.insert("properties".into(), Value::Array(properties(&scan.coverage)));
    }
    doc
}
