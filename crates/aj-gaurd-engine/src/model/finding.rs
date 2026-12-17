use crate::model::language::{Language, Severity};
use crate::model::triage::TriageResult;
use serde::{Deserialize, Serialize};

/// Exact byte and 1-based UTF-8 line/column location in a source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextSpan {
    pub start_byte: usize,
    pub end_byte: usize,
    /// 1-based line number.
    pub start_line: usize,
    /// 1-based UTF-8 byte column within `start_line`.
    pub start_col: usize,
    /// 1-based line number.
    pub end_line: usize,
    /// 1-based UTF-8 byte column within `end_line`.
    pub end_col: usize,
}

/// One hop along a source-to-sink taint path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceStep {
    pub file_path: String,
    pub line: usize,
    pub symbol: String,
    pub note: String,
}

/// Client-agnostic vulnerability finding emitted by `aj-gaurd-engine`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub cwe_id: String,
    pub owasp_2025: String,
    pub language: Language,
    pub file_path: String,
    pub span: TextSpan,
    pub snippet: String,
    #[serde(default)]
    pub taint_trace: Vec<TraceStep>,
    pub message: String,
    pub remediation: String,
    pub suppressed: bool,
    #[serde(default)]
    pub triage: Option<TriageResult>,
}
