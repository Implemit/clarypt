//! The rule packs: ast-grep YAML rules, one file per language, each with
//! metadata that says which algorithm a match means.
//!
//! `metadata.algorithm` names a fixed algorithm (`rsa.GenerateKey` is RSA).
//! `metadata.from` names the metavariable holding a string the code passes,
//! read with `metadata.context` (`Signature.getInstance("SHA1withRSA")`).

use ast_grep_config::{GlobalRules, RuleConfig, from_yaml_string};
use ast_grep_core::tree_sitter::LanguageExt;
use ast_grep_language::SupportLang;
use serde::Deserialize;

use crate::names::{self, Alg, Context};

const PACKS: [(&str, &str); 5] = [
    ("java", include_str!("../rules/java.yml")),
    ("csharp", include_str!("../rules/csharp.yml")),
    ("go", include_str!("../rules/go.yml")),
    ("python", include_str!("../rules/python.yml")),
    ("javascript", include_str!("../rules/javascript.yml")),
];

/// The JavaScript pack also runs on TypeScript, whose grammars differ.
const JS_ALSO: [&str; 2] = ["typescript", "tsx"];

#[derive(Debug, thiserror::Error)]
pub enum RulesError {
    #[error("rule pack {pack}: {message}")]
    Pack { pack: String, message: String },
    #[error("rule {id}: {message}")]
    Metadata { id: String, message: String },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    algorithm: Option<String>,
    from: Option<String>,
    context: Option<String>,
}

enum What {
    Fixed(Alg),
    From { var: String, ctx: Context },
}

struct Rule {
    config: RuleConfig<SupportLang>,
    what: What,
}

/// Rules ready to match, grouped by language.
pub struct Rules {
    rules: Vec<Rule>,
}

impl std::fmt::Debug for Rules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rules").field("count", &self.rules.len()).finish()
    }
}

/// A match: algorithm, line (from 1) and the rule's id.
pub(crate) struct Hit {
    pub alg: Alg,
    pub line: usize,
    pub rule: String,
}

fn what(config: &RuleConfig<SupportLang>) -> Result<What, RulesError> {
    let bad = |message: String| RulesError::Metadata {
        id: config.id.clone(),
        message,
    };
    let raw = serde_json::to_value(&config.metadata).map_err(|e| bad(e.to_string()))?;
    let meta: Meta = serde_json::from_value(raw).map_err(|e| bad(e.to_string()))?;
    match (meta.algorithm, meta.from, meta.context) {
        (Some(a), None, None) => names::fixed(&a)
            .map(What::Fixed)
            .ok_or_else(|| bad(format!("unknown algorithm {a}"))),
        (None, Some(var), Some(c)) => Context::parse(&c)
            .map(|ctx| What::From { var, ctx })
            .ok_or_else(|| bad(format!("unknown context {c}"))),
        _ => Err(bad("needs algorithm, or from with context".into())),
    }
}

fn load(pack: &str, yaml: &str, rules: &mut Vec<Rule>) -> Result<(), RulesError> {
    let configs =
        from_yaml_string::<SupportLang>(yaml, &GlobalRules::default()).map_err(|e| RulesError::Pack {
            pack: pack.into(),
            message: e.to_string(),
        })?;
    for config in configs {
        let what = what(&config)?;
        rules.push(Rule { config, what });
    }
    Ok(())
}

impl Rules {
    pub fn builtin() -> Result<Self, RulesError> {
        let mut rules = Vec::new();
        for (pack, yaml) in PACKS {
            load(pack, yaml, &mut rules)?;
            if pack == "javascript" {
                for lang in JS_ALSO {
                    let yaml = yaml.replace("language: javascript", &format!("language: {lang}"));
                    load(lang, &yaml, &mut rules)?;
                }
            }
        }
        Ok(Self { rules })
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Every match in one source file.
    pub(crate) fn matches(&self, lang: SupportLang, source: &str) -> Vec<Hit> {
        let root = lang.ast_grep(source);
        let mut hits = Vec::new();
        for rule in self.rules.iter().filter(|r| r.config.language == lang) {
            for m in root.root().find_all(&rule.config.matcher) {
                let line = m.start_pos().line() + 1;
                let algs = match &rule.what {
                    What::Fixed(a) => vec![*a],
                    What::From { var, ctx } => m
                        .get_env()
                        .get_match(var)
                        .map(|n| names::read(&n.text(), *ctx))
                        .unwrap_or_default(),
                };
                hits.extend(algs.into_iter().map(|alg| Hit {
                    alg,
                    line,
                    rule: rule.config.id.clone(),
                }));
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pack_loads() {
        let rules = Rules::builtin().unwrap_or_else(|e| panic!("{e}"));
        // Java 11, C# 16, Go 14, Python 15, JavaScript 14 run three times.
        assert_eq!(rules.len(), 11 + 16 + 14 + 15 + 14 * 3);
    }
}
