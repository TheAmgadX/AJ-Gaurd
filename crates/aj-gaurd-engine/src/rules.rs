use crate::error::EngineError;
use crate::model::{Language, Rule, RuleMode};
use regex::Regex;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use tree_sitter::Query;

include!(concat!(env!("OUT_DIR"), "/builtin_rules.rs"));

/// Immutable compiled representation of a single YAML rule for one language.
pub struct CompiledRule {
    pub rule: Rule,
    pub query: Query,
    pub vuln_capture_index: Option<u32>,
    pub arg_capture_index: Option<u32>,
    pub literal_capture_index: Option<u32>,
    pub secret_patterns: Vec<Regex>,
}

/// Immutable, thread-safe rule configuration shared via `Arc<EngineConfig>`.
pub struct EngineConfig {
    pub rules_hash: String,
    rules_by_lang: HashMap<Language, Vec<CompiledRule>>,
}

impl EngineConfig {
    /// Load and compile all `.yaml`/`.yml` rule files from a directory recursively.
    pub fn load_from_dir(rules_dir: &Path) -> Result<Self, EngineError> {
        let mut yaml_files = Vec::new();
        collect_yaml_files(rules_dir, &mut yaml_files)?;
        yaml_files.sort();

        let mut raw_rules = Vec::new();
        let mut hash_acc: u64 = 0xcbf2_9ce4_8422_2325; // FNV-1a offset basis

        for path in &yaml_files {
            let contents = fs::read_to_string(path).map_err(|source| EngineError::Io {
                path: path.clone(),
                source,
            })?;
            hash_acc = fnv1a_extend(hash_acc, contents.as_bytes());

            let parsed = parse_rule_file(path, &contents)?;
            raw_rules.extend(parsed);
        }

        Self::from_rules(raw_rules, format!("{hash_acc:016x}"))
    }

    /// Load and compile the embedded default rules bundled at compile time.
    pub fn load_builtin() -> Result<Self, EngineError> {
        let mut raw_rules = Vec::new();
        let mut hash_acc: u64 = 0xcbf2_9ce4_8422_2325;

        for (rel_path, contents) in BUILTIN_YAML_RULES {
            hash_acc = fnv1a_extend(hash_acc, contents.as_bytes());
            let parsed = parse_rule_file(Path::new(rel_path), contents)?;
            raw_rules.extend(parsed);
        }

        Self::from_rules(raw_rules, format!("{hash_acc:016x}"))
    }

    /// Compile an explicit list of rules (handy for unit tests).
    pub fn from_rules(rules: Vec<Rule>, rules_hash: String) -> Result<Self, EngineError> {
        let mut rules_by_lang: HashMap<Language, Vec<CompiledRule>> = HashMap::new();

        for rule in rules {
            validate_rule(&rule)?;
            let secret_patterns = compile_secret_patterns(&rule)?;
            for &lang in &rule.languages {
                let ts_lang = lang.ts_language();
                let query = Query::new(&ts_lang, &rule.tree_sitter_query).map_err(|source| {
                    EngineError::QueryCompile {
                        rule_id: rule.id.clone(),
                        language: lang.as_str().to_string(),
                        source,
                    }
                })?;

                let vuln_capture_index = query.capture_index_for_name("vuln");
                let arg_capture_index = query.capture_index_for_name("arg");
                let literal_capture_index = query.capture_index_for_name("literal");
                rules_by_lang.entry(lang).or_default().push(CompiledRule {
                    rule: rule.clone(),
                    query,
                    vuln_capture_index,
                    arg_capture_index,
                    literal_capture_index,
                    secret_patterns: secret_patterns.clone(),
                });
            }
        }

        Ok(Self {
            rules_hash,
            rules_by_lang,
        })
    }

    pub fn rules_for(&self, language: Language) -> &[CompiledRule] {
        self.rules_by_lang
            .get(&language)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn rule_count(&self) -> usize {
        self.rules_by_lang.values().map(Vec::len).sum()
    }
}

fn compile_secret_patterns(rule: &Rule) -> Result<Vec<Regex>, EngineError> {
    let Some(spec) = &rule.secret_spec else {
        return Ok(Vec::new());
    };
    spec.patterns
        .iter()
        .map(|pattern| {
            Regex::new(pattern).map_err(|source| EngineError::SecretRegexCompile {
                rule_id: rule.id.clone(),
                pattern: pattern.clone(),
                source,
            })
        })
        .collect()
}

fn validate_rule(rule: &Rule) -> Result<(), EngineError> {
    if rule.id.trim().is_empty() {
        return Err(EngineError::InvalidRule {
            rule_id: "<empty>".into(),
            reason: "rule id cannot be empty".into(),
        });
    }
    if rule.languages.is_empty() {
        return Err(EngineError::InvalidRule {
            rule_id: rule.id.clone(),
            reason: "at least one language must be specified".into(),
        });
    }
    if rule.mode == RuleMode::Taint && rule.taint_spec.is_none() {
        return Err(EngineError::InvalidRule {
            rule_id: rule.id.clone(),
            reason: "taint rules must define taint_spec".into(),
        });
    }
    if rule.mode == RuleMode::SecretHeuristic && rule.secret_spec.is_none() {
        return Err(EngineError::InvalidRule {
            rule_id: rule.id.clone(),
            reason: "secret_heuristic rules must define secret_spec".into(),
        });
    }
    Ok(())
}

fn parse_rule_file(path: &Path, contents: &str) -> Result<Vec<Rule>, EngineError> {
    // Allow either a single rule document or a YAML list of rules per file.
    if contents.trim_start().starts_with('-') {
        yaml_serde::from_str::<Vec<Rule>>(contents).map_err(|source| EngineError::YamlRule {
            path: path.to_path_buf(),
            source,
        })
    } else {
        let single =
            yaml_serde::from_str::<Rule>(contents).map_err(|source| EngineError::YamlRule {
                path: path.to_path_buf(),
                source,
            })?;
        Ok(vec![single])
    }
}

fn collect_yaml_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), EngineError> {
    let entries = fs::read_dir(dir).map_err(|source| EngineError::Io {
        path: dir.to_path_buf(),
        source,
    })?;

    for entry in entries {
        let entry = entry.map_err(|source| EngineError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.is_dir() {
            collect_yaml_files(&path, out)?;
        } else if matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("yaml" | "yml")
        ) {
            out.push(path);
        }
    }
    Ok(())
}

fn fnv1a_extend(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}
