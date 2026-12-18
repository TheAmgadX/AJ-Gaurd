pub mod cache;
pub mod error;
pub mod eval;
pub mod graph;
pub mod model;
pub mod parser;
pub mod rules;
pub mod scanner;
pub mod secrets;
pub mod span;
pub mod taint;

pub use cache::{CacheStore, ScanStats};
pub use error::EngineError;
pub use eval::{EvalReport, Expectation, evaluate_samples};
pub use graph::ProjectTaintGraph;
pub use model::{
    Finding, Language, NoOpTriageHook, Rule, RuleMode, ScanReport, SecretSpec, Severity,
    SeverityCounts, TaintSpec, TextSpan, TraceStep, TriageHook, TriageRequest, TriageResult,
    TriageVerdict,
};
pub use rules::{CompiledRule, EngineConfig};
pub use scanner::Engine;
