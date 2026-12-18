use crate::model::{Language, Severity, TextSpan};
use serde::{Deserialize, Serialize};

/// Unique identifier for a function node in `ProjectTaintGraph`: `"<file_path>::<fn_name>"`.
pub type NodeId = String;

/// One local sink reachable from a function parameter or local taint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParamSink {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub cwe_id: String,
    pub owasp_2025: String,
    pub message: String,
    pub remediation: String,
    pub span: TextSpan,
    pub snippet: String,
    pub suppressed: bool,
    pub sink_symbol: String,
    /// Parameter index (0-based) that feeds this sink when tainted.
    pub param_idx: usize,
}

/// Sink inside a function fed by the return value of another call (`FromCallReturn`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallReturnSink {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub cwe_id: String,
    pub owasp_2025: String,
    pub message: String,
    pub remediation: String,
    pub span: TextSpan,
    pub snippet: String,
    pub suppressed: bool,
    pub sink_symbol: String,
    pub origin: ArgTaintOrigin,
}

/// How an argument passed at a call site obtained its taint inside the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArgTaintOrigin {
    /// Argument is untainted (e.g., constant literal or sanitized expression).
    Clean,
    /// Argument originates directly from a rule `Source` inside the caller.
    LocalSource { line: usize, symbol: String },
    /// Argument flows from caller's parameter `param_idx`.
    FromParam(usize),
    /// Argument flows from the return value of another call assigned to a local variable.
    FromCallReturn {
        callee_name: String,
        #[serde(default)]
        qualifier: Option<String>,
        callee_arg_origins: Vec<ArgTaintOrigin>,
        line: usize,
    },
}

/// Unresolved outgoing call recorded during single-file extraction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallSite {
    pub callee_name: String,
    pub qualifier: Option<String>,
    pub line: usize,
    /// Variable receiving the call's return value (used for return-taint chains).
    pub assigned_to: Option<String>,
    pub args: Vec<ArgTaintOrigin>,
}

/// Resolved directed edge in `ProjectTaintGraph`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallEdge {
    pub caller: NodeId,
    pub callee: NodeId,
    pub line: usize,
    pub args: Vec<ArgTaintOrigin>,
}

/// Import / include directive extracted from a source file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportRef {
    /// Module or file hint (e.g. `"utils.db"`, `"./db"`, `"db.h"`).
    pub module_hint: String,
    /// Optional imported symbol name (e.g. `"run_query"`), or `None` for whole module/header.
    pub symbol: Option<String>,
}

/// One function node in `ProjectTaintGraph`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionNode {
    pub id: NodeId,
    pub file_path: String,
    pub language: Language,
    pub name: String,
    pub line: usize,
    /// Deterministic hash of function body + summary; unchanged hashes keep `changed = false`.
    pub body_hash: String,
    /// Dirty flag: only `changed == true` nodes trigger backward/forward BFS on incremental updates.
    pub changed: bool,
    pub param_names: Vec<String>,
    /// True if this function directly produces or reads an untrusted `Source`.
    pub is_source: bool,
    /// Line/symbol note if this function directly returns untrusted data.
    pub source_note: Option<(usize, String)>,
    /// Parameter indices that flow into this function's `return` value.
    pub param_to_return: Vec<usize>,
    /// Sinks inside this function that become vulnerable when `param_idx` is tainted.
    pub param_sinks: Vec<ParamSink>,
    /// Sinks inside this function fed by the return value of a helper call.
    pub call_sinks: Vec<CallReturnSink>,
    /// Outgoing function calls extracted before cross-file linking.
    pub call_sites: Vec<CallSite>,
}

/// Extracted graph contribution for one source file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileGraphSlice {
    pub file_path: String,
    pub language: Language,
    pub imports: Vec<ImportRef>,
    pub functions: Vec<FunctionNode>,
}
