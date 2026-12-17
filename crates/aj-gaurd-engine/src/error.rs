use std::path::PathBuf;
use thiserror::Error;

/// Errors produced by `aj-gaurd-engine`.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse YAML rule file {path}: {source}")]
    YamlRule {
        path: PathBuf,
        #[source]
        source: yaml_serde::Error,
    },

    #[error("invalid rule '{rule_id}': {reason}")]
    InvalidRule { rule_id: String, reason: String },

    #[error("failed to compile tree-sitter query for rule '{rule_id}' ({language}): {source}")]
    QueryCompile {
        rule_id: String,
        language: String,
        #[source]
        source: tree_sitter::QueryError,
    },

    #[error("failed to compile secret regex '{pattern}' for rule '{rule_id}': {source}")]
    SecretRegexCompile {
        rule_id: String,
        pattern: String,
        #[source]
        source: regex::Error,
    },

    #[error("failed to configure tree-sitter parser for {language}: {source}")]
    ParserLanguage {
        language: String,
        #[source]
        source: tree_sitter::LanguageError,
    },

    #[error("tree-sitter failed to produce a syntax tree for {path}")]
    ParseFailed { path: PathBuf },
}
