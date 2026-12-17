use crate::model::finding::Finding;
use crate::model::language::{Language, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Aggregated finding counts across severity levels.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub suppressed: usize,
}

impl SeverityCounts {
    pub fn record(&mut self, severity: Severity, suppressed: bool) {
        if suppressed {
            self.suppressed += 1;
            return;
        }
        match severity {
            Severity::Critical => self.critical += 1,
            Severity::High => self.high += 1,
            Severity::Medium => self.medium += 1,
            Severity::Low => self.low += 1,
        }
    }

    pub fn active_total(&self) -> usize {
        self.critical + self.high + self.medium + self.low
    }
}

/// Full scan result shared by CLI, LSP, and Web API adapters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool_version: String,
    pub scanned_at: String,
    pub target: String,
    pub files_scanned: usize,
    pub files_by_language: BTreeMap<Language, usize>,
    pub duration_ms: u64,
    pub summary_counts: SeverityCounts,
    pub findings: Vec<Finding>,
}
