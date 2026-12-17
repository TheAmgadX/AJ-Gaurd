use crate::model::language::{Language, Severity};
use serde::{Deserialize, Serialize};

/// Execution mode for a vulnerability rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    QueryOnly,
    Taint,
    SecretHeuristic,
}

/// Taint tracking parameters for injection/data-flow rules (Phase 2/3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaintSpec {
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub propagators: Vec<String>,
    #[serde(default)]
    pub sanitizers: Vec<String>,
    #[serde(default)]
    pub sink_arg_indices: Vec<usize>,
    #[serde(default)]
    pub safe_if_constant: bool,
}

/// Secret detection thresholds for hardcoded credential rules (Phase 2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretSpec {
    #[serde(default)]
    pub patterns: Vec<String>,
    pub min_entropy: f64,
    pub min_length: usize,
}

/// Data-driven vulnerability rule loaded from `rules/*.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub languages: Vec<Language>,
    pub severity: Severity,
    pub cwe_id: String,
    pub owasp_2025: String,
    pub mode: RuleMode,
    pub tree_sitter_query: String,
    #[serde(default)]
    pub taint_spec: Option<TaintSpec>,
    #[serde(default)]
    pub secret_spec: Option<SecretSpec>,
    pub description: String,
    pub remediation: String,
}
