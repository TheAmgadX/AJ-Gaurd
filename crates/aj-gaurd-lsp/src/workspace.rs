use crate::diagnostics::finding_to_diagnostic;
use crate::position::path_to_uri;
use aj_gaurd_engine::cache::hash::fnv1a_hex;
use aj_gaurd_engine::cache::io::{load_cache, save_cache};
use aj_gaurd_engine::cache::CacheStore;
use aj_gaurd_engine::graph::model::FileGraphSlice;
use aj_gaurd_engine::parser::scan_and_extract_with_scratch;
use aj_gaurd_engine::{Engine, Finding, Language, ProjectTaintGraph};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::task::JoinHandle;
use tower_lsp_server::ls_types::{Diagnostic, Uri};
use tree_sitter::{Parser, QueryCursor};

/// Mutable workspace state protected by async `RwLock` inside the LSP backend.
#[derive(Default)]
pub struct WorkspaceState {
    pub root_path: Option<PathBuf>,
    pub open_docs: HashMap<Uri, String>,
    pub debounce_tasks: HashMap<Uri, JoinHandle<()>>,
    pub findings_by_path: HashMap<String, Vec<Finding>>,
    pub published_uris: HashSet<Uri>,
    pub graph: Arc<ProjectTaintGraph>,
    pub cache: Option<CacheStore>,
}

/// Output produced by blocking workspace/file scan operations.
pub struct DiagnosticsBatch {
    pub updates: Vec<(Uri, Vec<Diagnostic>)>,
}

/// Perform a full workspace scan (`.aj-gaurd/` cache + `.gitignore` + scoped BFS) on a blocking thread.
pub fn scan_workspace_blocking(
    engine: &Engine,
    root: &Path,
) -> Result<(CacheStore, HashMap<String, Vec<Finding>>, DiagnosticsBatch), String> {
    let (report, _) = engine
        .scan_path_with_stats(root, false)
        .map_err(|e| e.to_string())?;

    let cache = load_cache(root, &engine.config().rules_hash)
        .unwrap_or_else(|| CacheStore::new(engine.config().rules_hash.clone()));

    let mut by_path: HashMap<String, Vec<Finding>> = HashMap::new();
    for f in report.findings {
        by_path.entry(f.file_path.clone()).or_default().push(f);
    }

    let mut updates = Vec::new();
    for (file_path, findings) in &by_path {
        let path = Path::new(file_path);
        let Ok(source) = fs::read_to_string(path) else {
            continue;
        };
        if let Some(uri) = path_to_uri(path) {
            let diags = findings
                .iter()
                .filter(|f| !f.suppressed)
                .map(|f| finding_to_diagnostic(&source, f))
                .collect();
            updates.push((uri, diags));
        }
    }

    Ok((cache, by_path, DiagnosticsBatch { updates }))
}

/// Scan a single live-edited buffer using an in-memory overlay on `graph` (does not mutate cache).
pub fn scan_live_buffer_blocking(
    engine: &Engine,
    graph: &ProjectTaintGraph,
    file_path: &Path,
    language: Language,
    source: &str,
) -> Result<Vec<Finding>, String> {
    let mut parser = Parser::new();
    let mut cursor = QueryCursor::new();
    let (local_findings, slice) = scan_and_extract_with_scratch(
        engine.config(),
        file_path,
        language,
        source,
        &mut parser,
        &mut cursor,
    )
    .map_err(|e| e.to_string())?;

    let overlay_findings = graph.scan_with_overlay(slice);
    Ok(merge_file_findings(
        &file_path.to_string_lossy(),
        local_findings,
        &overlay_findings,
    ))
}

/// Commit a saved file into `graph` + `.aj-gaurd/` cache using `changed: bool` + backward/forward BFS.
pub fn scan_saved_file_blocking(
    engine: &Engine,
    root: Option<&Path>,
    cache_opt: Option<CacheStore>,
    file_path: &Path,
    language: Language,
    source: &str,
) -> Result<(CacheStore, Vec<(String, Vec<Finding>)>), String> {
    let mut parser = Parser::new();
    let mut cursor = QueryCursor::new();
    let (local_findings, slice): (Vec<Finding>, FileGraphSlice) = scan_and_extract_with_scratch(
        engine.config(),
        file_path,
        language,
        source,
        &mut parser,
        &mut cursor,
    )
    .map_err(|e| e.to_string())?;

    let key = file_path.to_string_lossy().to_string();
    let mut store = cache_opt.unwrap_or_else(|| CacheStore::new(engine.config().rules_hash.clone()));

    let mut invalidated = HashSet::new();
    invalidated.insert(key.clone());

    let changed = store.graph.apply_file_slice(slice);
    store.files.insert(
        key.clone(),
        aj_gaurd_engine::cache::CachedFileEntry {
            content_hash: fnv1a_hex(source.as_bytes()),
            mtime_nanos: 0,
            local_findings,
        },
    );

    let mut affected_files = HashSet::new();
    affected_files.insert(key);

    if changed > 0 {
        let (affected_sources, new_cross) = store.graph.scan_changed_and_reset();
        for src_id in &affected_sources {
            if let Some(node) = store.graph.nodes.get(src_id) {
                invalidated.insert(node.file_path.clone());
                affected_files.insert(node.file_path.clone());
            }
        }
        for f in &new_cross {
            affected_files.insert(f.file_path.clone());
        }
        store.evict_cross_file_findings(&invalidated);
        store.cross_file_findings.extend(new_cross);
    }

    if let Some(root_dir) = root {
        let _ = save_cache(root_dir, &store);
    }

    let mut updated_per_file = Vec::new();
    for path_key in affected_files {
        let locals = store
            .files
            .get(&path_key)
            .map(|e| e.local_findings.clone())
            .unwrap_or_default();
        let merged = merge_file_findings(&path_key, locals, &store.cross_file_findings);
        updated_per_file.push((path_key, merged));
    }

    Ok((store, updated_per_file))
}

fn merge_file_findings(
    file_path: &str,
    local_findings: Vec<Finding>,
    cross_findings: &[Finding],
) -> Vec<Finding> {
    let mut by_key: HashMap<(String, usize, usize), Finding> = HashMap::new();
    for f in local_findings {
        if !f.suppressed {
            by_key.insert((f.rule_id.clone(), f.span.start_byte, f.span.end_byte), f);
        }
    }
    for f in cross_findings {
        if f.file_path == file_path && !f.suppressed {
            by_key
                .entry((f.rule_id.clone(), f.span.start_byte, f.span.end_byte))
                .and_modify(|existing| {
                    if f.taint_trace.len() > existing.taint_trace.len() {
                        *existing = f.clone();
                    }
                })
                .or_insert_with(|| f.clone());
        }
    }
    let mut out: Vec<Finding> = by_key.into_values().collect();
    out.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
    });
    out
}
