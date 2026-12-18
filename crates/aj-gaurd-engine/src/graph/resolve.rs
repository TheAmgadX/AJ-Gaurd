use crate::graph::model::{CallEdge, FunctionNode, ImportRef, NodeId};
use crate::model::Language;
use std::collections::HashMap;
use std::path::Path;

/// Resolve outgoing `CallSite`s across files into directed `edges` and `reverse_edges`.
pub fn rebuild_edges(
    nodes: &HashMap<NodeId, FunctionNode>,
    imports_by_file: &HashMap<String, Vec<ImportRef>>,
) -> (HashMap<NodeId, Vec<CallEdge>>, HashMap<NodeId, Vec<NodeId>>) {
    let by_name = index_by_name(nodes);
    let mut edges: HashMap<NodeId, Vec<CallEdge>> = HashMap::new();
    let mut reverse_edges: HashMap<NodeId, Vec<NodeId>> = HashMap::new();

    for (caller_id, caller_node) in nodes {
        let caller_imports = imports_by_file
            .get(&caller_node.file_path)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        for call in &caller_node.call_sites {
            if let Some(callee_id) = resolve_callee_id(
                &caller_node.file_path,
                caller_node.language,
                &call.callee_name,
                call.qualifier.as_deref(),
                caller_imports,
                nodes,
                &by_name,
            ) {
                if callee_id == *caller_id {
                    continue;
                }
                edges.entry(caller_id.clone()).or_default().push(CallEdge {
                    caller: caller_id.clone(),
                    callee: callee_id.clone(),
                    line: call.line,
                    args: call.args.clone(),
                });
                let rev = reverse_edges.entry(callee_id).or_default();
                if !rev.contains(caller_id) {
                    rev.push(caller_id.clone());
                }
            }
        }
    }

    (edges, reverse_edges)
}

/// Resolve a callee name from `caller_file` using same-file, import-guided, or unique-name lookup.
pub fn resolve_callee_id(
    caller_file: &str,
    caller_lang: Language,
    callee_name: &str,
    qualifier: Option<&str>,
    caller_imports: &[ImportRef],
    nodes: &HashMap<NodeId, FunctionNode>,
    by_name: &HashMap<String, Vec<NodeId>>,
) -> Option<NodeId> {
    resolve_callee_id_lookup(
        caller_file,
        caller_lang,
        callee_name,
        qualifier,
        caller_imports,
        &|id| nodes.get(id),
        by_name,
    )
}

/// Resolve a callee name using an arbitrary node-lookup closure (supports borrowed overlays).
pub fn resolve_callee_id_lookup<'a>(
    caller_file: &str,
    caller_lang: Language,
    callee_name: &str,
    qualifier: Option<&str>,
    caller_imports: &[ImportRef],
    get_node: &dyn Fn(&str) -> Option<&'a FunctionNode>,
    by_name: &HashMap<String, Vec<NodeId>>,
) -> Option<NodeId> {
    let same_file_id = format!("{caller_file}::{callee_name}");
    if get_node(&same_file_id).is_some() {
        return Some(same_file_id);
    }

    let candidates = by_name.get(callee_name)?;
    if let Some(same_file_match) = candidates
        .iter()
        .find(|id| get_node(id.as_str()).is_some_and(|n| n.file_path == caller_file))
    {
        return Some(same_file_match.clone());
    }

    let same_lang: Vec<&NodeId> = candidates
        .iter()
        .filter(|id| get_node(id.as_str()).is_some_and(|n| n.language == caller_lang))
        .collect();

    if same_lang.is_empty() {
        return None;
    }

    // 1. Try matching explicit import/include hints.
    for imp in caller_imports {
        let symbol_matches = imp.symbol.as_deref() == Some(callee_name);
        let qualifier_matches = qualifier.is_some_and(|q| module_matches_qualifier(&imp.module_hint, q));
        if symbol_matches || qualifier_matches || imp.symbol.is_none() {
            if let Some(matched) = same_lang.iter().find(|id| {
                get_node(id.as_str())
                    .is_some_and(|n| path_matches_module(&n.file_path, &imp.module_hint))
            }) {
                return Some((*matched).clone());
            }
        }
    }

    // 2. If a qualifier like `db` is present without an explicit import, match file stem.
    if let Some(q) = qualifier
        && let Some(matched) = same_lang.iter().find(|id| {
            get_node(id.as_str())
                .is_some_and(|n| file_stem(&n.file_path) == q)
        })
    {
        return Some((*matched).clone());
    }

    // 3. Fallback: unambiguous single definition across the workspace.
    if same_lang.len() == 1 {
        return Some(same_lang[0].clone());
    }

    None
}

pub fn index_by_name(nodes: &HashMap<NodeId, FunctionNode>) -> HashMap<String, Vec<NodeId>> {
    let mut by_name: HashMap<String, Vec<NodeId>> = HashMap::new();
    for (id, node) in nodes {
        by_name.entry(node.name.clone()).or_default().push(id.clone());
    }
    by_name
}

fn module_matches_qualifier(module_hint: &str, qualifier: &str) -> bool {
    let tail = module_hint
        .rsplit(['.', '/', '\\'])
        .next()
        .unwrap_or(module_hint);
    tail == qualifier
}

fn path_matches_module(file_path: &str, module_hint: &str) -> bool {
    let norm_path = file_path.replace('\\', "/");
    let norm_mod = module_hint
        .trim_start_matches("./")
        .trim_start_matches("../")
        .replace('.', "/");
    let mod_stem = Path::new(&norm_mod)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&norm_mod);

    // Match `"utils/db"` against `".../utils/db.py"`, `"db.h"` against `".../db.c"`,
    // or Go package paths like `"myproj/internal/repo"` against `".../internal/repo/user_repo.go"`.
    let path_without_ext = norm_path
        .rsplit_once('.')
        .map(|(stem, _)| stem)
        .unwrap_or(&norm_path);
    let parent_dir = Path::new(&norm_path)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("");
    let raw_mod = module_hint.trim_start_matches("./").trim_start_matches("../");
    let raw_tail = raw_mod.rsplit('/').next().unwrap_or(raw_mod);

    path_without_ext.ends_with(&norm_mod)
        || path_without_ext.ends_with(&format!("/{mod_stem}"))
        || file_stem(&norm_path) == mod_stem
        || (!parent_dir.is_empty()
            && (parent_dir.ends_with(raw_mod)
                || parent_dir.rsplit('/').next() == Some(raw_tail)))
}

fn file_stem(path: &str) -> &str {
    Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(path)
}
