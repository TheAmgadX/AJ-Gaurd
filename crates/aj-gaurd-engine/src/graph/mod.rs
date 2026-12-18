pub mod bfs;
pub mod extract;
pub mod imports;
pub mod model;
pub mod origin;
pub mod overlay;
pub mod resolve;

use bfs::{collect_affected_sources, run_bfs_from_sources};
use model::{CallEdge, FileGraphSlice, FunctionNode, ImportRef, NodeId};
use overlay::OverlayGraph;
use resolve::rebuild_edges;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Cross-file function-level taint graph with incremental `changed` node tracking.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectTaintGraph {
    pub nodes: HashMap<NodeId, FunctionNode>,
    pub edges: HashMap<NodeId, Vec<CallEdge>>,
    pub reverse_edges: HashMap<NodeId, Vec<NodeId>>,
    pub file_index: HashMap<String, Vec<NodeId>>,
    pub imports_by_file: HashMap<String, Vec<ImportRef>>,
}

impl ProjectTaintGraph {
    /// Insert or replace one file's nodes, setting `changed = true` only when `body_hash` changed.
    /// Returns the number of nodes marked `changed = true`.
    pub fn apply_file_slice(&mut self, mut slice: FileGraphSlice) -> usize {
        let mut old_hashes: HashMap<String, String> = HashMap::new();
        if let Some(old_ids) = self.file_index.remove(&slice.file_path) {
            for id in old_ids {
                if let Some(old_node) = self.nodes.remove(&id) {
                    old_hashes.insert(id, old_node.body_hash);
                }
            }
        }

        let mut changed_count = 0;
        let mut new_ids = Vec::with_capacity(slice.functions.len());

        for func in &mut slice.functions {
            let was_same = old_hashes
                .get(&func.id)
                .is_some_and(|prev| prev == &func.body_hash);
            func.changed = !was_same;
            if func.changed {
                changed_count += 1;
            }
            new_ids.push(func.id.clone());
            self.nodes.insert(func.id.clone(), func.clone());
        }

        self.file_index.insert(slice.file_path.clone(), new_ids);
        self.imports_by_file
            .insert(slice.file_path, slice.imports);
        changed_count
    }

    /// Remove all graph nodes and imports belonging to a deleted file.
    pub fn remove_file(&mut self, file_path: &str) {
        if let Some(old_ids) = self.file_index.remove(file_path) {
            for id in old_ids {
                self.nodes.remove(&id);
            }
        }
        self.imports_by_file.remove(file_path);
    }

    /// Rebuild resolved cross-file `edges` and `reverse_edges`.
    pub fn relink_edges(&mut self) {
        let (edges, reverse_edges) = rebuild_edges(&self.nodes, &self.imports_by_file);
        self.edges = edges;
        self.reverse_edges = reverse_edges;
    }

    /// Run backward+forward scoped BFS over `changed == true` nodes and reset `changed = false`.
    /// Returns `(affected_source_ids, cross_file_findings)`.
    pub fn scan_changed_and_reset(&mut self) -> (Vec<NodeId>, Vec<crate::model::Finding>) {
        self.relink_edges();
        let affected_sources = collect_affected_sources(self);
        let findings = run_bfs_from_sources(self, &affected_sources);
        for node in self.nodes.values_mut() {
            node.changed = false;
        }
        (affected_sources, findings)
    }

    /// Run full BFS from every source in the graph (used on cold builds or cache miss).
    pub fn scan_all_sources(&mut self) -> Vec<crate::model::Finding> {
        self.relink_edges();
        let mut all_sources: Vec<NodeId> = self
            .nodes
            .iter()
            .filter(|(_, n)| n.is_source || !n.call_sinks.is_empty())
            .map(|(id, _)| id.clone())
            .collect();
        all_sources.sort();
        let findings = run_bfs_from_sources(self, &all_sources);
        for node in self.nodes.values_mut() {
            node.changed = false;
        }
        findings
    }

    /// Evaluate an in-memory buffer overlay without cloning unchanged graph files.
    pub fn scan_with_overlay(&self, overlay: FileGraphSlice) -> Vec<crate::model::Finding> {
        let view = OverlayGraph::new(self, overlay);
        let affected_sources = collect_affected_sources(&view);
        run_bfs_from_sources(&view, &affected_sources)
    }
}
