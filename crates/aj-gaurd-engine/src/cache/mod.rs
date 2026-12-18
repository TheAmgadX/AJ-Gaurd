pub mod hash;
pub mod io;

use crate::graph::ProjectTaintGraph;
use crate::model::Finding;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Cached parse + rule findings for a single source file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFileEntry {
    pub content_hash: String,
    pub mtime_nanos: u128,
    pub local_findings: Vec<Finding>,
}

/// Persistent `.aj-gaurd/cache.json` state for fast incremental scans.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStore {
    pub schema_version: u32,
    pub rules_hash: String,
    pub files: HashMap<String, CachedFileEntry>,
    pub graph: ProjectTaintGraph,
    pub cross_file_findings: Vec<Finding>,
}

impl CacheStore {
    pub const SCHEMA_VERSION: u32 = 2;

    pub fn new(rules_hash: String) -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION,
            rules_hash,
            files: HashMap::new(),
            graph: ProjectTaintGraph::default(),
            cross_file_findings: Vec::new(),
        }
    }

    /// Evict cached cross-file findings whose sink or taint trace touches any invalidated file.
    pub fn evict_cross_file_findings(&mut self, invalidated_files: &HashSet<String>) {
        if invalidated_files.is_empty() {
            return;
        }
        self.cross_file_findings.retain(|f| {
            let sink_touched = invalidated_files.contains(&f.file_path);
            let trace_touched = f
                .taint_trace
                .iter()
                .any(|step| invalidated_files.contains(&step.file_path));
            !(sink_touched || trace_touched)
        });
    }
}

/// Telemetry counters describing cache hits and incremental graph work during a scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanStats {
    pub files_total: usize,
    pub cache_hits: usize,
    pub files_reparsed: usize,
    pub changed_nodes: usize,
    pub affected_sources_scanned: usize,
}
