use crate::model::finding::Finding;
use serde::{Deserialize, Serialize};

/// Stage-2 LLM triage verdict (optional, never invoked on live keystrokes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TriageVerdict {
    Confirmed,
    LikelyFalsePositive,
    NeedsReview,
}

/// Optional Stage-2 triage metadata attached to a finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageResult {
    pub verdict: TriageVerdict,
    pub confidence: f32,
    pub reasoning: String,
    pub suggested_patch: Option<String>,
}

/// Input payload for optional Stage-2 triage hooks.
#[derive(Debug, Clone)]
pub struct TriageRequest {
    pub finding: Finding,
    pub context_snippet: String,
}

/// Optional Stage-2 triage hook interface (Phase 7).
pub trait TriageHook: Send + Sync {
    fn triage(&self, req: &TriageRequest) -> Result<Option<TriageResult>, String>;
}

/// Default offline no-op triage hook.
#[derive(Debug, Default)]
pub struct NoOpTriageHook;

impl TriageHook for NoOpTriageHook {
    fn triage(&self, _req: &TriageRequest) -> Result<Option<TriageResult>, String> {
        Ok(None)
    }
}
