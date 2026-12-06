//! Cryptography libraries named in dependency manifests and lock files, with
//! the version, scope and whether that version offers post-quantum
//! algorithms. Only libraries in [`LIBRARIES`] are reported; files are parsed,
//! never run, and no package manager is called.

use quick_xml::Reader;
use quick_xml::events::Event;
use serde::Serialize;
use serde_json::Value;

/// Package ecosystems, named as in package URLs (purl).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Npm,
    Pypi,
    Golang,
    Cargo,
    Maven,
    Nuget,
}

impl Ecosystem {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pypi => "pypi",
            Self::Golang => "golang",
            Self::Cargo => "cargo",
            Self::Maven => "maven",
            Self::Nuget => "nuget",
        }
    }
}

/// Where a library is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Shipped with the application.
    Prod,
    /// Development or build only.
    Dev,
    Test,
    /// The file does not say.
    Unknown,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prod => "prod",
            Self::Dev => "dev",
            Self::Test => "test",
            Self::Unknown => "unknown",
        }
    }
}

impl Provenance {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::Declared => "declared",
        }
    }
}

impl PqState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Upgrade => "upgrade",
            Self::Unknown => "unknown",
            Self::Replace => "replace",
        }
    }
}

/// How firm the version is (plan §0.5: source reference, then resolved).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provenance {
    /// A lock file: the version that is installed.
    Resolved,
    /// A manifest: the version asked for, which may not be the one installed.
    Declared,
}

/// What a library offers for post-quantum cryptography.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offers {
    /// Post-quantum algorithms from this version on.
    From(&'static str),
    /// Post-quantum algorithms in every version.
    Always,
    /// Classical public-key algorithms only.
    Never,
}

/// The state of the version found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PqState {
    /// This version offers post-quantum algorithms.
    Ready,
    /// A later version does.
    Upgrade,
    /// The version is not known, so neither is the answer.
    Unknown,
    /// No version does: replace the library.
    Replace,
}

/// A cryptography library this scanner knows.
#[derive(Debug)]
pub struct Library {
    pub ecosystem: Ecosystem,
    /// As written in manifests: `group:artifact` for Maven, lower case for
    /// PyPI and NuGet.
    pub name: &'static str,
    pub offers: Offers,
    pub note: &'static str,
    pub source: &'static str,
}

/// Checked 6 December 2026.
pub const LIBRARIES: &[Library] = &[
    Library {
        ecosystem: Ecosystem::Pypi,
        name: "cryptography",
        offers: Offers::From("49.0.0"),
        note: "ML-KEM and ML-DSA when built with OpenSSL 3.5 or later",
        source: "https://cryptography.io/en/49.0.0/changelog/",
    },
    Library {
        ecosystem: Ecosystem::Pypi,
        name: "rsa",
        offers: Offers::Never,
        note: "RSA only",
        source: "https://pypi.org/project/rsa/",
    },
    Library {
        ecosystem: Ecosystem::Pypi,
        name: "ecdsa",
        offers: Offers::Never,
        note: "ECDSA and EdDSA only",
        source: "https://pypi.org/project/ecdsa/",
    },
    Library {
        ecosystem: Ecosystem::Npm,
        name: "node-forge",
        offers: Offers::Never,
        note: "RSA and classical ciphers only",
        source: "https://www.npmjs.com/package/node-forge",
    },
    Library {
        ecosystem: Ecosystem::Npm,
        name: "elliptic",
        offers: Offers::Never,
        note: "Elliptic curves only",
        source: "https://www.npmjs.com/package/elliptic",
    },
    Library {
        ecosystem: Ecosystem::Npm,
        name: "@noble/post-quantum",
        offers: Offers::Always,
        note: "ML-KEM, ML-DSA and SLH-DSA",
        source: "https://www.npmjs.com/package/@noble/post-quantum",
    },
    Library {
        ecosystem: Ecosystem::Golang,
        name: "go",
        offers: Offers::From("1.24"),
        note: "crypto/mlkem, and X25519MLKEM768 by default in crypto/tls",
        source: "https://go.dev/doc/go1.24",
    },
    Library {
        ecosystem: Ecosystem::Golang,
        name: "github.com/cloudflare/circl",
        offers: Offers::Always,
        note: "Post-quantum KEMs and signatures",
        source: "https://github.com/cloudflare/circl",
    },
    Library {
        ecosystem: Ecosystem::Cargo,
        name: "rustls",
        offers: Offers::From("0.23.22"),
        note: "X25519MLKEM768 with the aws-lc-rs provider",
        source: "https://docs.rs/crate/rustls/latest/source/src/manual/defaults.rs",
    },
    Library {
        ecosystem: Ecosystem::Cargo,
        name: "aws-lc-rs",
        offers: Offers::Always,
        note: "ML-KEM",
        source: "https://docs.rs/aws-lc-rs",
    },
    Library {
        ecosystem: Ecosystem::Cargo,
        name: "ring",
        offers: Offers::Never,
        note: "Classical algorithms only",
        source: "https://docs.rs/ring",
    },
    Library {
        ecosystem: Ecosystem::Cargo,
        name: "rsa",
        offers: Offers::Never,
        note: "RSA only",
        source: "https://docs.rs/rsa",
    },
    Library {
        ecosystem: Ecosystem::Cargo,
        name: "ml-kem",
        offers: Offers::Always,
        note: "ML-KEM",
        source: "https://docs.rs/ml-kem",
    },
    Library {
        ecosystem: Ecosystem::Cargo,
        name: "ml-dsa",
        offers: Offers::Always,
        note: "ML-DSA",
        source: "https://docs.rs/ml-dsa",
    },
    Library {
        ecosystem: Ecosystem::Maven,
        name: "org.bouncycastle:bcprov-jdk18on",
        offers: Offers::From("1.79"),
        note: "ML-KEM, ML-DSA and SLH-DSA",
        source: "https://bouncycastle.org/resources/latest-nist-pqc-standards-and-more-bouncy-castle-java-1-79/",
    },
    Library {
        ecosystem: Ecosystem::Maven,
        name: "org.bouncycastle:bcprov-jdk15on",
        offers: Offers::Never,
        note: "Last release 1.70; move to bcprov-jdk18on",
        source: "https://www.bouncycastle.org/download/bouncy-castle-java/",
    },
    Library {
        ecosystem: Ecosystem::Nuget,
        name: "bouncycastle.cryptography",
        offers: Offers::From("2.5.0"),
        note: "ML-KEM, ML-DSA and SLH-DSA",
        source: "https://www.bouncycastle.org/resources/nist-pqc-support-and-more-bouncy-castle-c-net-2-5-0/",
    },
    Library {
        ecosystem: Ecosystem::Nuget,
        name: ".net",
        offers: Offers::From("10.0"),
        note: "MLKem, MLDsa and SlhDsa with OpenSSL 3.5 or Windows CNG support",
        source: "https://devblogs.microsoft.com/dotnet/post-quantum-cryptography-in-dotnet/",
    },
];

/// A known cryptography library found in a manifest or lock file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dependency {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: Option<String>,
    pub scope: Scope,
    pub provenance: Provenance,
    pub state: PqState,
    /// The first version with post-quantum algorithms, when there is one.
    pub pq_from: Option<&'static str>,
    pub note: &'static str,
    pub source: &'static str,
    pub path: String,
    pub line: Option<usize>,
}

impl Dependency {
    /// Package URL, such as `pkg:pypi/cryptography@46.0.1`.
    pub fn purl(&self) -> String {
        let name = match self.ecosystem {
            Ecosystem::Maven => self.name.replacen(':', "/", 1),
            _ => self.name.replace('@', "%40"),
        };
        match &self.version {
            Some(v) => format!("pkg:{}/{name}@{v}", self.ecosystem.as_str()),
            None => format!("pkg:{}/{name}", self.ecosystem.as_str()),
        }
    }
}

/// The kinds of file read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Manifest {
    PackageLock,
    Requirements,
    PoetryLock,
    UvLock,
    GoMod,
    CargoLock,
    Pom,
    Gradle,
    NugetLock,
    CsProj,
}

impl Manifest {
    pub(crate) fn of(file_name: &str) -> Option<Self> {
        let lower = file_name.to_ascii_lowercase();
        Some(match lower.as_str() {
            "package-lock.json" | "npm-shrinkwrap.json" => Self::PackageLock,
            "poetry.lock" => Self::PoetryLock,
            "uv.lock" => Self::UvLock,
            "go.mod" => Self::GoMod,
            "cargo.lock" => Self::CargoLock,
            "pom.xml" => Self::Pom,
            "build.gradle" | "build.gradle.kts" => Self::Gradle,
            "packages.lock.json" => Self::NugetLock,
            n if n.starts_with("requirements") && n.ends_with(".txt") => Self::Requirements,
            n if n.ends_with(".csproj") => Self::CsProj,
            _ => return None,
        })
    }

    fn provenance(self) -> Provenance {
        match self {
            Self::PackageLock | Self::PoetryLock | Self::UvLock | Self::CargoLock | Self::NugetLock => {
                Provenance::Resolved
            }
            Self::Requirements | Self::GoMod | Self::Pom | Self::Gradle | Self::CsProj => {
                Provenance::Declared
            }
        }
    }
}

fn normalise(eco: Ecosystem, name: &str) -> String {
    match eco {
        Ecosystem::Pypi => name.to_ascii_lowercase().replace(['_', '.'], "-"),
        Ecosystem::Nuget => name.to_ascii_lowercase(),
        _ => name.to_owned(),
    }
}

fn known(eco: Ecosystem, name: &str) -> Option<&'static Library> {
    let n = normalise(eco, name);
    LIBRARIES.iter().find(|l| l.ecosystem == eco && l.name == n)
}

/// Leading numbers of a version: `48.0.0rc1` is [48, 0, 0], `v1.2` is [1, 2].
fn numbers(v: &str) -> Option<Vec<u64>> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let mut out = Vec::new();
    for part in v.split('.') {
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            break;
        }
        out.push(digits.parse().ok()?);
        if digits.len() != part.len() {
            break;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Whether `version` is at least `from`, comparing numbers only.
fn at_least(version: &str, from: &str) -> Option<bool> {
    let (mut a, mut b) = (numbers(version)?, numbers(from)?);
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    Some(a >= b)
}

fn state(lib: &Library, version: Option<&str>) -> PqState {
    match lib.offers {
        Offers::Always => PqState::Ready,
        Offers::Never => PqState::Replace,
        Offers::From(from) => match version.and_then(|v| at_least(v, from)) {
            Some(true) => PqState::Ready,
            Some(false) => PqState::Upgrade,
            None => PqState::Unknown,
        },
    }
}

/// Where an entry is: a known line, or text to look for once the entry
/// matches a known library (lock files hold thousands of entries).
enum Line {
    At(usize),
    Find(String),
}

/// One entry as read from a file, before it is matched to [`LIBRARIES`].
struct Entry {
    eco: Ecosystem,
    name: String,
    version: Option<String>,
    scope: Scope,
    line: Line,
}

/// The line (from 1) of the first line holding `needle`.
fn line_of(text: &str, needle: &str) -> Option<usize> {
    text.lines().position(|l| l.contains(needle)).map(|i| i + 1)
}

fn find(needle: String) -> Line {
    Line::Find(needle)
}

/// Read one file. Unreadable or malformed files give nothing.
pub(crate) fn read(kind: Manifest, text: &str, path: &str) -> Vec<Dependency> {
    let entries = match kind {
        Manifest::PackageLock => package_lock(text),
        Manifest::Requirements => requirements(text, path),
        Manifest::PoetryLock => toml_lock(text, Ecosystem::Pypi, true),
        Manifest::UvLock => toml_lock(text, Ecosystem::Pypi, false),
        Manifest::CargoLock => toml_lock(text, Ecosystem::Cargo, false),
        Manifest::GoMod => go_mod(text),
        Manifest::Pom => pom(text),
        Manifest::Gradle => gradle(text),
        Manifest::NugetLock => nuget_lock(text),
        Manifest::CsProj => csproj(text),
    };
    let mut out: Vec<Dependency> = entries
        .into_iter()
        .filter_map(|e| {
            let lib = known(e.eco, &e.name)?;
            Some(Dependency {
                ecosystem: e.eco,
                name: lib.name.to_owned(),
                state: state(lib, e.version.as_deref()),
                pq_from: match lib.offers {
                    Offers::From(v) => Some(v),
                    _ => None,
                },
                version: e.version,
                scope: e.scope,
                provenance: kind.provenance(),
                note: lib.note,
                source: lib.source,
                path: path.to_owned(),
                line: match e.line {
                    Line::At(n) => Some(n),
                    Line::Find(needle) => line_of(text, &needle),
                },
            })
        })
        .collect();
    out.sort_by(|a, b| (&a.name, &a.version, a.scope).cmp(&(&b.name, &b.version, b.scope)));
    out.dedup_by(|a, b| a.name == b.name && a.version == b.version && a.scope == b.scope);
    out
}

fn package_lock(text: &str) -> Vec<Entry> {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let scope = |v: &Value| {
        if v["dev"].as_bool() == Some(true) {
            Scope::Dev
        } else {
            Scope::Prod
        }
    };
    let mut out = Vec::new();
    if let Some(packages) = doc["packages"].as_object() {
        for (key, v) in packages {
            let Some(at) = key.rfind("node_modules/") else {
                continue;
            };
            let name = &key[at + "node_modules/".len()..];
            out.push(Entry {
                eco: Ecosystem::Npm,
                name: name.to_owned(),
                version: v["version"].as_str().map(str::to_owned),
                scope: scope(v),
                line: find(format!("\"{key}\"")),
            });
        }
    } else if let Some(deps) = doc["dependencies"].as_object() {
        for (name, v) in deps {
            out.push(Entry {
                eco: Ecosystem::Npm,
                name: name.clone(),
                version: v["version"].as_str().map(str::to_owned),
                scope: scope(v),
                line: find(format!("\"{name}\"")),
            });
        }
    }
    out
}

fn requirements(text: &str, path: &str) -> Vec<Entry> {
    let file = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    let scope = if file.contains("test") {
        Scope::Test
    } else if file.contains("dev") {
        Scope::Dev
    } else {
        Scope::Prod
    };
    text.lines()
        .enumerate()
        .filter_map(|(i, raw)| {
            let line = raw.split('#').next().unwrap_or_default().trim();
            if line.is_empty() || line.starts_with('-') {
                return None;
            }
            let line = line.split(';').next().unwrap_or_default().trim();
            let end = line
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
                .unwrap_or(line.len());
            let name = &line[..end];
            let rest = line[end..].trim_start();
            let rest = rest
                .strip_prefix('[')
                .map_or(rest, |r| r.split_once(']').map_or("", |x| x.1).trim_start());
            let version = rest
                .strip_prefix("===")
                .or_else(|| rest.strip_prefix("=="))
                .map(|v| v.split(',').next().unwrap_or_default().trim().to_owned())
                .filter(|v| !v.is_empty() && !v.contains('*'));
            (!name.is_empty()).then(|| Entry {
                eco: Ecosystem::Pypi,
                name: name.to_owned(),
                version,
                scope,
                line: Line::At(i + 1),
            })
        })
        .collect()
}

/// `[[package]]` tables of poetry.lock, uv.lock and Cargo.lock.
fn toml_lock(text: &str, eco: Ecosystem, poetry: bool) -> Vec<Entry> {
    let Ok(doc) = toml::from_str::<toml::Table>(text) else {
        return Vec::new();
    };
    let Some(packages) = doc.get("package").and_then(|p| p.as_array()) else {
        return Vec::new();
    };
    packages
        .iter()
        .filter_map(|p| {
            let name = p.get("name")?.as_str()?;
            let version = p.get("version").and_then(|v| v.as_str()).map(str::to_owned);
            let scope = if !poetry {
                Scope::Unknown
            } else if let Some(groups) = p.get("groups").and_then(|g| g.as_array()) {
                if groups.iter().any(|g| g.as_str() == Some("main")) {
                    Scope::Prod
                } else {
                    Scope::Dev
                }
            } else {
                match p.get("category").and_then(|c| c.as_str()) {
                    Some("main") => Scope::Prod,
                    Some("dev") => Scope::Dev,
                    _ => Scope::Unknown,
                }
            };
            Some(Entry {
                eco,
                name: name.to_owned(),
                line: find(format!("name = \"{name}\"")),
                version,
                scope,
            })
        })
        .collect()
}

fn go_mod(text: &str) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut in_block = false;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let body = line.split("//").next().unwrap_or_default().trim();
        if let Some(v) = body.strip_prefix("go ") {
            out.push(Entry {
                eco: Ecosystem::Golang,
                name: "go".into(),
                version: Some(v.trim().to_owned()),
                scope: Scope::Prod,
                line: Line::At(i + 1),
            });
            continue;
        }
        if body == "require (" {
            in_block = true;
            continue;
        }
        if in_block && body == ")" {
            in_block = false;
            continue;
        }
        let spec = if in_block {
            body
        } else if let Some(s) = body.strip_prefix("require ") {
            s.trim()
        } else {
            continue;
        };
        let mut parts = spec.split_whitespace();
        if let (Some(name), Some(version)) = (parts.next(), parts.next()) {
            out.push(Entry {
                eco: Ecosystem::Golang,
                name: name.to_owned(),
                version: Some(version.trim_start_matches('v').to_owned()),
                scope: Scope::Prod,
                line: Line::At(i + 1),
            });
        }
    }
    out
}

fn gradle_scope(configuration: &str) -> Scope {
    let c = configuration.to_ascii_lowercase();
    if c.starts_with("test") || c.starts_with("androidtest") {
        Scope::Test
    } else if c == "compileonly" || c == "annotationprocessor" || c == "kapt" {
        Scope::Dev
    } else {
        Scope::Prod
    }
}

/// `implementation("group:artifact:version")` and the Groovy forms.
fn gradle(text: &str) -> Vec<Entry> {
    text.lines()
        .enumerate()
        .filter_map(|(i, raw)| {
            let line = raw.trim();
            let configuration: String = line.chars().take_while(char::is_ascii_alphanumeric).collect();
            if configuration.is_empty() {
                return None;
            }
            let quote = line.find(['"', '\''])?;
            let q = line[quote..].chars().next()?;
            let rest = &line[quote + 1..];
            let coords = &rest[..rest.find(q)?];
            let mut parts = coords.split(':');
            let (group, artifact) = (parts.next()?, parts.next()?);
            let version = parts
                .next()
                .filter(|v| !v.is_empty() && !v.contains('$'))
                .map(str::to_owned);
            Some(Entry {
                eco: Ecosystem::Maven,
                name: format!("{group}:{artifact}"),
                version,
                scope: gradle_scope(&configuration),
                line: Line::At(i + 1),
            })
        })
        .collect()
}

fn nuget_lock(text: &str) -> Vec<Entry> {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (framework, packages) in doc["dependencies"].as_object().into_iter().flatten() {
        out.extend(framework_entry(framework, find(format!("\"{framework}\""))));
        for (name, v) in packages.as_object().into_iter().flatten() {
            out.push(Entry {
                eco: Ecosystem::Nuget,
                name: name.clone(),
                version: v["resolved"].as_str().map(str::to_owned),
                scope: Scope::Prod,
                line: find(format!("\"{name}\"")),
            });
        }
    }
    out
}

/// A .NET target framework such as `net10.0` as the `.net` platform entry.
fn framework_entry(tfm: &str, line: Line) -> Option<Entry> {
    let tfm = tfm.split('/').next().unwrap_or(tfm).trim();
    let v = tfm.strip_prefix("net")?;
    let v = v.split('-').next().unwrap_or(v);
    // net48 and netstandard2.0 are not .NET 5 or later.
    (v.contains('.') && numbers(v).is_some()).then(|| Entry {
        eco: Ecosystem::Nuget,
        name: ".net".into(),
        version: Some(v.to_owned()),
        scope: Scope::Prod,
        line,
    })
}

/// Reads XML elements, refusing a DOCTYPE. Calls `on` with the path of
/// element names, the attributes, and the text of each element.
fn xml_walk(text: &str, mut on: impl FnMut(&[String], &[(String, String)], Option<&str>, usize)) {
    let mut reader = Reader::from_str(text);
    let mut path: Vec<String> = Vec::new();
    let mut attrs: Vec<Vec<(String, String)>> = Vec::new();
    let (mut seen, mut line) = (0usize, 1usize);
    loop {
        let pos = usize::try_from(reader.buffer_position()).unwrap_or(0);
        line += text
            .as_bytes()
            .get(seen..pos)
            .map_or(0, |b| b.iter().filter(|&&c| c == b'\n').count());
        seen = seen.max(pos);
        match reader.read_event() {
            Ok(Event::DocType(_)) | Err(_) | Ok(Event::Eof) => return,
            Ok(Event::Start(e)) => {
                path.push(e.local_name().as_ref().to_owned());
                let a: Vec<(String, String)> = e
                    .attributes()
                    .flatten()
                    .map(|a| (a.key.local_name().as_ref().to_owned(), a.value.to_string()))
                    .collect();
                on(&path, &a, None, line);
                attrs.push(a);
            }
            Ok(Event::Empty(e)) => {
                path.push(e.local_name().as_ref().to_owned());
                let a: Vec<(String, String)> = e
                    .attributes()
                    .flatten()
                    .map(|a| (a.key.local_name().as_ref().to_owned(), a.value.to_string()))
                    .collect();
                on(&path, &a, None, line);
                path.pop();
            }
            Ok(Event::Text(t)) => {
                let s = t.into_inner().to_string();
                if let Some(a) = attrs.last() {
                    let s = s.trim();
                    if !s.is_empty() {
                        on(&path, a, Some(s), line);
                    }
                }
            }
            Ok(Event::End(_)) => {
                path.pop();
                attrs.pop();
            }
            Ok(_) => {}
        }
        if path.len() > 64 {
            return;
        }
    }
}

fn pom(text: &str) -> Vec<Entry> {
    #[derive(Default)]
    struct Dep {
        group: String,
        artifact: String,
        version: String,
        scope: String,
        line: usize,
    }
    let mut props: Vec<(String, String)> = Vec::new();
    let mut deps: Vec<Dep> = Vec::new();
    xml_walk(text, |path, _, value, line| {
        let names: Vec<&str> = path.iter().map(String::as_str).collect();
        match (names.as_slice(), value) {
            (["project", "properties", key], Some(v)) => props.push(((*key).to_owned(), v.to_owned())),
            ([.., "dependencies", "dependency"], None) => deps.push(Dep {
                line,
                ..Dep::default()
            }),
            ([.., "dependency", field], Some(v)) => {
                if let Some(d) = deps.last_mut() {
                    match *field {
                        "groupId" => d.group = v.to_owned(),
                        "artifactId" => d.artifact = v.to_owned(),
                        "version" => d.version = v.to_owned(),
                        "scope" => d.scope = v.to_owned(),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    });
    deps.into_iter()
        .map(|d| {
            let version = match d.version.strip_prefix("${").and_then(|v| v.strip_suffix('}')) {
                Some(key) => props.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()),
                None => Some(d.version).filter(|v| !v.is_empty()),
            };
            let scope = match d.scope.as_str() {
                "" | "compile" | "runtime" => Scope::Prod,
                "test" => Scope::Test,
                "provided" | "system" => Scope::Dev,
                _ => Scope::Unknown,
            };
            Entry {
                eco: Ecosystem::Maven,
                name: format!("{}:{}", d.group, d.artifact),
                version,
                scope,
                line: Line::At(d.line),
            }
        })
        .collect()
}

fn csproj(text: &str) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    xml_walk(text, |path, attrs, value, line| {
        let attr = |k: &str| attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        match (path.last().map(String::as_str), value) {
            (Some("PackageReference"), None) => {
                if let Some(name) = attr("Include") {
                    let private = attr("PrivateAssets").is_some_and(|v| v.eq_ignore_ascii_case("all"));
                    out.push(Entry {
                        eco: Ecosystem::Nuget,
                        name,
                        version: attr("Version"),
                        scope: if private { Scope::Dev } else { Scope::Prod },
                        line: Line::At(line),
                    });
                }
            }
            (Some("Version"), Some(v)) if path.len() >= 2 && path[path.len() - 2] == "PackageReference" => {
                if let Some(e) = out.last_mut().filter(|e| e.version.is_none()) {
                    e.version = Some(v.to_owned());
                }
            }
            (Some("TargetFramework" | "TargetFrameworks"), Some(v)) => {
                out.extend(v.split(';').filter_map(|t| framework_entry(t, Line::At(line))));
            }
            _ => {}
        }
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_number() {
        assert_eq!(at_least("49.0.0", "49.0.0"), Some(true));
        assert_eq!(at_least("48.0.0rc1", "49.0.0"), Some(false));
        assert_eq!(at_least("1.80", "1.79"), Some(true));
        assert_eq!(at_least("v1.24.3", "1.24"), Some(true));
        assert_eq!(at_least("1.9", "1.24"), Some(false));
        assert_eq!(at_least("latest", "1.0"), None);
    }

    #[test]
    fn frameworks_from_dotnet_5_on() {
        assert!(framework_entry("net10.0", Line::At(1)).is_some());
        assert!(framework_entry("net8.0-windows", Line::At(1)).is_some());
        assert!(framework_entry("net48", Line::At(1)).is_none());
        assert!(framework_entry("netstandard2.0", Line::At(1)).is_none());
    }

    #[test]
    fn package_urls() {
        let d = Dependency {
            ecosystem: Ecosystem::Npm,
            name: "@noble/post-quantum".into(),
            version: Some("0.5.2".into()),
            scope: Scope::Prod,
            provenance: Provenance::Resolved,
            state: PqState::Ready,
            pq_from: None,
            note: "",
            source: "",
            path: String::new(),
            line: None,
        };
        assert_eq!(d.purl(), "pkg:npm/%40noble/post-quantum@0.5.2");
    }
}
