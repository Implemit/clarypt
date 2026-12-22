//! Walking folders of code: `.gitignore` honoured, hidden folders, symbolic
//! links and dependency folders passed over, size and count limits kept.

use std::borrow::Cow;
use std::path::Path;

use ast_grep_core::Language;
use ast_grep_language::SupportLang;
use ignore::WalkBuilder;

use crate::deps::{self, Manifest};
use crate::iac;
use crate::rules::Rules;
use crate::{CodeScan, KeyInCode, Use};

/// How far a scan goes.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Source and key files to look at before stopping.
    pub max_files: u64,
    /// Larger files are counted and skipped.
    pub max_bytes: u64,
    /// Lock files run larger than source files.
    pub max_manifest_bytes: u64,
    pub max_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_files: 200_000,
            max_bytes: 1024 * 1024,
            max_manifest_bytes: 16 * 1024 * 1024,
            max_depth: 24,
        }
    }
}

/// Folders of other people's code, build output and caches.
const SKIP_DIRS: [&str; 16] = [
    "node_modules",
    "bower_components",
    "vendor",
    "third_party",
    "target",
    "dist",
    "build",
    "out",
    "bin",
    "obj",
    "__pycache__",
    "venv",
    "site-packages",
    "packages",
    "Pods",
    "DerivedData",
];

/// Key files kept beside code.
const KEY_EXTENSIONS: [&str; 4] = ["pem", "key", "p8", "pk8"];

/// A path for display, with home folders shown as `~`.
pub fn display_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    let sep = if s.contains('\\') && !s.contains('/') {
        '\\'
    } else {
        '/'
    };
    let parts: Vec<&str> = s.split(sep).collect();
    let lower = |i: usize| parts.get(i).map(|x| x.to_ascii_lowercase());
    let home_len = match (lower(0).as_deref(), lower(1).as_deref()) {
        (Some(""), Some("home" | "users")) => 3,
        (Some(""), Some("root")) => 2,
        (Some(d), Some("users")) if d.len() == 2 && d.ends_with(':') => 3,
        _ => return s.into_owned(),
    };
    match parts.get(home_len..) {
        Some([]) => "~".into(),
        Some(rest) => format!("~{sep}{}", rest.join(&sep.to_string())),
        None => s.into_owned(),
    }
}

fn language_name(lang: SupportLang) -> &'static str {
    match lang {
        SupportLang::C => "c",
        SupportLang::Cpp => "cpp",
        SupportLang::Rust => "rust",
        SupportLang::Ruby => "ruby",
        SupportLang::Php => "php",
        SupportLang::Java => "java",
        SupportLang::CSharp => "csharp",
        SupportLang::Go => "go",
        SupportLang::Python => "python",
        SupportLang::JavaScript => "javascript",
        SupportLang::TypeScript | SupportLang::Tsx => "typescript",
        #[allow(unreachable_patterns)]
        _ => "other",
    }
}

/// PEM private key headers in a file: line (from 1) and label.
fn private_keys(text: &str) -> Vec<(usize, String)> {
    let dashes = "-----";
    let open = format!("{dashes}BEGIN ");
    text.lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let at = line.find(&open)?;
            let rest = &line[at + open.len()..];
            let label = &rest[..rest.find(dashes)?];
            label.ends_with("PRIVATE KEY").then(|| (i + 1, label.to_owned()))
        })
        .collect()
}

pub(crate) fn scan(rules: &Rules, roots: &[&Path], limits: &Limits) -> CodeScan {
    let mut out = CodeScan::default();
    for root in roots {
        let shown = display_path(root);
        if !root.exists() {
            out.coverage.missing_roots.push(shown);
            continue;
        }
        out.coverage.roots.push(shown.clone());
        let walker = WalkBuilder::new(root)
            .follow_links(false)
            .hidden(true)
            .git_ignore(true)
            .git_exclude(false)
            .git_global(false)
            .ignore(false)
            .parents(false)
            .require_git(false)
            .max_depth(Some(limits.max_depth))
            .filter_entry(|e| {
                !(e.file_type().is_some_and(|t| t.is_dir())
                    && e.file_name().to_str().is_some_and(|n| SKIP_DIRS.contains(&n)))
            })
            .build();
        for entry in walker {
            let Ok(entry) = entry else {
                out.coverage.unreadable += 1;
                continue;
            };
            if !entry.file_type().is_some_and(|t| t.is_file()) {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy();
            let key_file = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| KEY_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()));
            let lang = SupportLang::from_path(path).filter(|_| !name.ends_with(".min.js"));
            let manifest = Manifest::of(&name);
            let maybe_iac = iac::maybe_iac_path(path);
            if lang.is_none() && !key_file && manifest.is_none() && !maybe_iac {
                continue;
            }
            if out.coverage.files_seen >= limits.max_files {
                out.coverage.limit_reached = true;
                break;
            }
            out.coverage.files_seen += 1;
            let max = if manifest.is_some() {
                limits.max_manifest_bytes
            } else {
                limits.max_bytes
            };
            if entry.metadata().map_or(true, |m| m.len() > max) {
                out.coverage.too_large += 1;
                continue;
            }
            let Ok(text) = std::fs::read_to_string(path) else {
                out.coverage.unreadable += 1;
                continue;
            };
            out.coverage.files_read += 1;
            let rel = path.strip_prefix(root).unwrap_or(path);
            let shown_path = if rel.as_os_str().is_empty() {
                shown.clone()
            } else {
                format!("{}/{}", shown.trim_end_matches('/'), rel.to_string_lossy())
            };
            if let Some(kind) = manifest {
                out.coverage.manifests_read += 1;
                out.dependencies.extend(deps::read(kind, &text, &shown_path));
                continue;
            }
            if let Some(kind) = iac::detect_kind(path, &text) {
                out.iac_findings.extend(iac::scan_file(kind, &shown_path, &text));
            }
            for (line, label) in private_keys(&text) {
                out.keys.push(KeyInCode {
                    path: shown_path.clone(),
                    line,
                    label,
                });
            }
            let Some(lang) = lang else { continue };
            let language = language_name(lang);
            *out.coverage.languages.entry(Cow::Borrowed(language)).or_default() += 1;
            for hit in rules.matches(lang, &text) {
                out.uses.push(Use {
                    algorithm: Cow::Borrowed(hit.alg.name),
                    primitive: Cow::Borrowed(hit.alg.primitive),
                    level: hit.alg.level,
                    path: shown_path.clone(),
                    line: hit.line,
                    language: Cow::Borrowed(language),
                    rule: hit.rule,
                });
            }
        }
    }
    out.uses
        .sort_by(|a, b| (&a.path, a.line, &a.algorithm).cmp(&(&b.path, b.line, &b.algorithm)));
    out.uses.dedup();
    out.keys.sort_by(|a, b| (&a.path, a.line).cmp(&(&b.path, b.line)));
    out.dependencies
        .sort_by(|a, b| (&a.name, &a.path, a.line).cmp(&(&b.name, &b.path, b.line)));
    out.iac_findings
        .sort_by(|a, b| (&a.path, a.line, &a.rule).cmp(&(&b.path, b.line, &b.rule)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_key_headers_give_label_and_line() {
        let d = "-".repeat(5);
        let text = format!(
            "x = \"\"\"\n{d}BEGIN RSA PRIVATE KEY{d}\nAAAA\n{d}END RSA PRIVATE KEY{d}\n{d}BEGIN CERTIFICATE{d}\n"
        );
        assert_eq!(private_keys(&text), vec![(2, "RSA PRIVATE KEY".to_owned())]);
    }

    #[test]
    fn home_folders_are_hidden() {
        assert_eq!(display_path(Path::new("/home/sam/app")), "~/app");
        assert_eq!(display_path(Path::new("/srv/app")), "/srv/app");
    }
}
