use crate::graph::model::{CallEdge, FileGraphSlice, FunctionNode, ImportRef, NodeId};
use crate::graph::resolve::resolve_callee_id_lookup;
use crate::graph::ProjectTaintGraph;
use std::collections::{HashMap, HashSet};

/// Read-only view over either a full `ProjectTaintGraph` or a single-file `OverlayGraph`.
pub trait GraphView {
    fn get_node(&self, id: &str) -> Option<&FunctionNode>;
    fn changed_node_ids(&self) -> Vec<NodeId>;
    fn imports_for(&self, file_path: &str) -> &[ImportRef];
    fn outgoing_edges(&self, id: &str) -> &[CallEdge];
    fn reverse_edges_for(&self, id: &str) -> &[NodeId];
    fn index_by_name(&self) -> HashMap<String, Vec<NodeId>>;
}

impl GraphView for ProjectTaintGraph {
    fn get_node(&self, id: &str) -> Option<&FunctionNode> {
        self.nodes.get(id)
    }

    fn changed_node_ids(&self) -> Vec<NodeId> {
        self.nodes
            .iter()
            .filter(|(_, n)| n.changed)
            .map(|(id, _)| id.clone())
            .collect()
    }

    fn imports_for(&self, file_path: &str) -> &[ImportRef] {
        self.imports_by_file
            .get(file_path)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    fn outgoing_edges(&self, id: &str) -> &[CallEdge] {
        self.edges.get(id).map(Vec::as_slice).unwrap_or(&[])
    }

    fn reverse_edges_for(&self, id: &str) -> &[NodeId] {
        self.reverse_edges
            .get(id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    fn index_by_name(&self) -> HashMap<String, Vec<NodeId>> {
        let mut by_name: HashMap<String, Vec<NodeId>> = HashMap::new();
        for (id, node) in &self.nodes {
            by_name.entry(node.name.clone()).or_default().push(id.clone());
        }
        by_name
    }
}

/// Borrowed single-file overlay over `&ProjectTaintGraph` (avoids cloning unchanged nodes).
pub struct OverlayGraph<'a> {
    base: &'a ProjectTaintGraph,
    overlay_file: String,
    overlay_nodes: HashMap<NodeId, FunctionNode>,
    removed_ids: HashSet<NodeId>,
    overlay_imports: Vec<ImportRef>,
    by_name: HashMap<String, Vec<NodeId>>,
    patched_edges: HashMap<NodeId, Vec<CallEdge>>,
    patched_reverse_edges: HashMap<NodeId, Vec<NodeId>>,
}

impl<'a> OverlayGraph<'a> {
    pub fn new(base: &'a ProjectTaintGraph, mut slice: FileGraphSlice) -> Self {
        let overlay_file = slice.file_path.clone();
        let removed_ids: HashSet<NodeId> = base
            .file_index
            .get(&overlay_file)
            .into_iter()
            .flatten()
            .cloned()
            .collect();

        let mut overlay_nodes = HashMap::with_capacity(slice.functions.len());
        for mut func in slice.functions.drain(..) {
            func.changed = true;
            overlay_nodes.insert(func.id.clone(), func);
        }

        let mut by_name: HashMap<String, Vec<NodeId>> = HashMap::new();
        for (id, node) in &base.nodes {
            if !removed_ids.contains(id) {
                by_name.entry(node.name.clone()).or_default().push(id.clone());
            }
        }
        for (id, node) in &overlay_nodes {
            by_name.entry(node.name.clone()).or_default().push(id.clone());
        }

        let mut view = Self {
            base,
            overlay_file,
            overlay_nodes,
            removed_ids,
            overlay_imports: slice.imports,
            by_name,
            patched_edges: HashMap::new(),
            patched_reverse_edges: HashMap::new(),
        };
        view.relink_affected_edges();
        view
    }

    fn relink_affected_edges(&mut self) {
        let callers_to_relink = self.collect_callers_to_relink();
        let mut new_edges = HashMap::new();

        for caller_id in &callers_to_relink {
            let Some(caller_node) = self.get_node(caller_id) else {
                continue;
            };
            let caller_imports = self.imports_for(&caller_node.file_path);
            let mut outgoing = Vec::new();
            for call in &caller_node.call_sites {
                if let Some(callee_id) = resolve_callee_id_lookup(
                    &caller_node.file_path,
                    caller_node.language,
                    &call.callee_name,
                    call.qualifier.as_deref(),
                    caller_imports,
                    &|id| self.get_node(id),
                    &self.by_name,
                ) && callee_id != *caller_id
                {
                    outgoing.push(CallEdge {
                        caller: caller_id.clone(),
                        callee: callee_id,
                        line: call.line,
                        args: call.args.clone(),
                    });
                }
            }
            new_edges.insert(caller_id.clone(), outgoing);
        }

        let mut touched_callees: HashSet<NodeId> = HashSet::new();
        touched_callees.extend(self.overlay_nodes.keys().cloned());
        touched_callees.extend(self.removed_ids.iter().cloned());
        for caller_id in &callers_to_relink {
            if let Some(old_list) = self.base.edges.get(caller_id) {
                for e in old_list {
                    touched_callees.insert(e.callee.clone());
                }
            }
            if let Some(new_list) = new_edges.get(caller_id) {
                for e in new_list {
                    touched_callees.insert(e.callee.clone());
                }
            }
        }

        for callee_id in touched_callees {
            if self.removed_ids.contains(&callee_id) && !self.overlay_nodes.contains_key(&callee_id) {
                self.patched_reverse_edges.insert(callee_id, Vec::new());
                continue;
            }
            let mut rev: Vec<NodeId> = self
                .base
                .reverse_edges
                .get(&callee_id)
                .into_iter()
                .flatten()
                .filter(|c| !self.removed_ids.contains(*c) && !callers_to_relink.contains(*c))
                .cloned()
                .collect();

            for (caller_id, edges) in &new_edges {
                if edges.iter().any(|e| e.callee == callee_id) && !rev.contains(caller_id) {
                    rev.push(caller_id.clone());
                }
            }
            self.patched_reverse_edges.insert(callee_id, rev);
        }

        self.patched_edges = new_edges;
    }

    fn collect_callers_to_relink(&self) -> HashSet<NodeId> {
        let mut callers: HashSet<NodeId> = self.overlay_nodes.keys().cloned().collect();

        if self.base.edges.is_empty() && !self.base.nodes.is_empty() {
            for id in self.base.nodes.keys() {
                if !self.removed_ids.contains(id) {
                    callers.insert(id.clone());
                }
            }
            return callers;
        }

        let mut affected_names: HashSet<&str> = HashSet::new();
        for node in self.overlay_nodes.values() {
            affected_names.insert(node.name.as_str());
        }
        for old_id in &self.removed_ids {
            if let Some(old_node) = self.base.nodes.get(old_id) {
                affected_names.insert(old_node.name.as_str());
            }
            if let Some(prev_callers) = self.base.reverse_edges.get(old_id) {
                for c in prev_callers {
                    if !self.removed_ids.contains(c) {
                        callers.insert(c.clone());
                    }
                }
            }
        }

        for (caller_id, node) in &self.base.nodes {
            if !self.removed_ids.contains(caller_id)
                && node
                    .call_sites
                    .iter()
                    .any(|cs| affected_names.contains(cs.callee_name.as_str()))
            {
                callers.insert(caller_id.clone());
            }
        }

        callers
    }
}

impl GraphView for OverlayGraph<'_> {
    fn get_node(&self, id: &str) -> Option<&FunctionNode> {
        if let Some(node) = self.overlay_nodes.get(id) {
            return Some(node);
        }
        if self.removed_ids.contains(id) {
            return None;
        }
        self.base.nodes.get(id)
    }

    fn changed_node_ids(&self) -> Vec<NodeId> {
        let mut ids: Vec<NodeId> = self.overlay_nodes.keys().cloned().collect();
        for (id, node) in &self.base.nodes {
            if node.changed && !self.removed_ids.contains(id) && !self.overlay_nodes.contains_key(id) {
                ids.push(id.clone());
            }
        }
        ids
    }

    fn imports_for(&self, file_path: &str) -> &[ImportRef] {
        if file_path == self.overlay_file {
            return &self.overlay_imports;
        }
        self.base
            .imports_by_file
            .get(file_path)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    fn outgoing_edges(&self, id: &str) -> &[CallEdge] {
        if let Some(edges) = self.patched_edges.get(id) {
            return edges.as_slice();
        }
        if self.removed_ids.contains(id) && !self.overlay_nodes.contains_key(id) {
            return &[];
        }
        self.base.edges.get(id).map(Vec::as_slice).unwrap_or(&[])
    }

    fn reverse_edges_for(&self, id: &str) -> &[NodeId] {
        if let Some(rev) = self.patched_reverse_edges.get(id) {
            return rev.as_slice();
        }
        if self.removed_ids.contains(id) && !self.overlay_nodes.contains_key(id) {
            return &[];
        }
        self.base
            .reverse_edges
            .get(id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    fn index_by_name(&self) -> HashMap<String, Vec<NodeId>> {
        self.by_name.clone()
    }
}
