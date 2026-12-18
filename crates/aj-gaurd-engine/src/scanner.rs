use crate::cache::hash::{file_mtime_nanos, fnv1a_hex};
use crate::cache::io::{load_cache, save_cache};
use crate::cache::{CacheStore, CachedFileEntry, ScanStats};
use crate::error::EngineError;
use crate::graph::model::FileGraphSlice;
use crate::model::{Finding, Language, ScanReport, SeverityCounts};
use crate::parser::{scan_and_extract_with_scratch, scan_source_with_scratch};
use crate::rules::EngineConfig;
use chrono::Utc;
use ignore::WalkBuilder;
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tree_sitter::{Parser, QueryCursor};

/// Thread-safe, synchronous SAST engine shared across CLI, LSP, and Web adapters.
pub struct Engine {
    config: Arc<EngineConfig>,
}

struct DirtyFileInput {
    path: PathBuf,
    key: String,
    language: Language,
    source: String,
    content_hash: String,
    mtime_nanos: u128,
}

struct DirtyFileOutput {
    key: String,
    content_hash: String,
    mtime_nanos: u128,
    findings: Vec<Finding>,
    slice: FileGraphSlice,
}

impl Engine {
    pub fn new(config: EngineConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }

    pub fn from_rules_dir(rules_dir: &Path) -> Result<Self, EngineError> {
        Ok(Self::new(EngineConfig::load_from_dir(rules_dir)?))
    }

    pub fn from_builtin() -> Result<Self, EngineError> {
        Ok(Self::new(EngineConfig::load_builtin()?))
    }

    pub fn config(&self) -> &Arc<EngineConfig> {
        &self.config
    }

    /// Scan an in-memory source buffer for a single file.
    pub fn scan_str(
        &self,
        file_path: &Path,
        language: Language,
        source: &str,
    ) -> Result<Vec<Finding>, EngineError> {
        let mut parser = Parser::new();
        let mut cursor = QueryCursor::new();
        let mut findings = scan_source_with_scratch(
            &self.config,
            file_path,
            language,
            source,
            &mut parser,
            &mut cursor,
        )?;
        sort_findings(&mut findings);
        Ok(findings)
    }

    /// Scan a single file or directory (using `.aj-gaurd/` cache + incremental graph BFS).
    pub fn scan_path(
        &self,
        target: &Path,
        include_suppressed: bool,
    ) -> Result<ScanReport, EngineError> {
        let (report, _) = self.scan_path_with_stats(target, include_suppressed)?;
        Ok(report)
    }

    /// Scan a single file or directory and return both `ScanReport` and cache/graph `ScanStats`.
    pub fn scan_path_with_stats(
        &self,
        target: &Path,
        include_suppressed: bool,
    ) -> Result<(ScanReport, ScanStats), EngineError> {
        self.scan_path_with_options(target, include_suppressed, true)
    }

    /// Scan a single file or directory, optionally bypassing `.aj-gaurd/` disk cache read/write.
    pub fn scan_path_with_options(
        &self,
        target: &Path,
        include_suppressed: bool,
        use_cache: bool,
    ) -> Result<(ScanReport, ScanStats), EngineError> {
        let started = Instant::now();
        if target.is_file() {
            return self.scan_single_file(target, include_suppressed, started);
        }

        let files = collect_target_files(target)?;
        let files_by_language = count_languages(&files);

        let (mut store, cold_cache) = if use_cache {
            match load_cache(target, &self.config.rules_hash) {
                Some(existing) => (existing, false),
                None => (CacheStore::new(self.config.rules_hash.clone()), true),
            }
        } else {
            (CacheStore::new(self.config.rules_hash.clone()), true)
        };

        let mut invalidated_files = remove_deleted_files(&files, &mut store);
        let (dirty_inputs, cache_hits) = partition_dirty_files(&files, &store)?;

        let parsed_outputs: Vec<Result<DirtyFileOutput, EngineError>> = dirty_inputs
            .par_iter()
            .map_init(
                || (Parser::new(), QueryCursor::new()),
                |(parser, cursor), item| {
                    let (findings, slice) = scan_and_extract_with_scratch(
                        &self.config,
                        &item.path,
                        item.language,
                        &item.source,
                        parser,
                        cursor,
                    )?;
                    Ok(DirtyFileOutput {
                        key: item.key.clone(),
                        content_hash: item.content_hash.clone(),
                        mtime_nanos: item.mtime_nanos,
                        findings,
                        slice,
                    })
                },
            )
            .collect();

        let mut changed_nodes = 0;
        let files_reparsed = dirty_inputs.len();

        for result in parsed_outputs {
            let out = result?;
            invalidated_files.insert(out.key.clone());
            changed_nodes += store.graph.apply_file_slice(out.slice);
            store.files.insert(
                out.key,
                CachedFileEntry {
                    content_hash: out.content_hash,
                    mtime_nanos: out.mtime_nanos,
                    local_findings: out.findings,
                },
            );
        }

        let affected_sources_scanned = update_cross_file_findings(
            &mut store,
            cold_cache,
            changed_nodes,
            &mut invalidated_files,
        );

        if use_cache {
            let _ = save_cache(target, &store);
        }

        let raw_findings = merge_local_and_cross_findings(&store);
        let (findings, summary_counts) = finalize_findings(raw_findings, include_suppressed);

        let stats = ScanStats {
            files_total: files.len(),
            cache_hits,
            files_reparsed,
            changed_nodes,
            affected_sources_scanned,
        };

        let report = ScanReport {
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            scanned_at: Utc::now().to_rfc3339(),
            target: target.to_string_lossy().to_string(),
            files_scanned: files.len(),
            files_by_language,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_counts,
            findings,
        };

        Ok((report, stats))
    }

    fn scan_single_file(
        &self,
        target: &Path,
        include_suppressed: bool,
        started: Instant,
    ) -> Result<(ScanReport, ScanStats), EngineError> {
        let mut files_by_language = BTreeMap::new();
        let mut raw_findings = Vec::new();
        let mut files_scanned = 0;

        if let Some(lang) = Language::from_path(target) {
            files_scanned = 1;
            files_by_language.insert(lang, 1);
            let source = fs::read_to_string(target).map_err(|err| EngineError::Io {
                path: target.to_path_buf(),
                source: err,
            })?;
            raw_findings = self.scan_str(target, lang, &source)?;
        }

        let (findings, summary_counts) = finalize_findings(raw_findings, include_suppressed);
        let stats = ScanStats {
            files_total: files_scanned,
            cache_hits: 0,
            files_reparsed: files_scanned,
            changed_nodes: 0,
            affected_sources_scanned: 0,
        };
        let report = ScanReport {
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            scanned_at: Utc::now().to_rfc3339(),
            target: target.to_string_lossy().to_string(),
            files_scanned,
            files_by_language,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_counts,
            findings,
        };
        Ok((report, stats))
    }
}

fn remove_deleted_files(
    current_files: &[(PathBuf, Language)],
    store: &mut CacheStore,
) -> HashSet<String> {
    let current_keys: HashSet<String> = current_files
        .iter()
        .map(|(p, _)| p.to_string_lossy().to_string())
        .collect();

    let deleted: Vec<String> = store
        .files
        .keys()
        .filter(|k| !current_keys.contains(*k))
        .cloned()
        .collect();

    let mut invalidated = HashSet::new();
    for path in deleted {
        invalidated.insert(path.clone());
        // Mark upstream callers of deleted nodes as changed so stale cross-file edges clear.
        if let Some(old_nodes) = store.graph.file_index.get(&path).cloned() {
            for nid in old_nodes {
                if let Some(callers) = store.graph.reverse_edges.get(&nid).cloned() {
                    for caller_id in callers {
                        if let Some(caller_node) = store.graph.nodes.get_mut(&caller_id) {
                            caller_node.changed = true;
                            invalidated.insert(caller_node.file_path.clone());
                        }
                    }
                }
            }
        }
        store.files.remove(&path);
        store.graph.remove_file(&path);
    }

    invalidated
}

fn partition_dirty_files(
    files: &[(PathBuf, Language)],
    store: &CacheStore,
) -> Result<(Vec<DirtyFileInput>, usize), EngineError> {
    let mut dirty = Vec::new();
    let mut cache_hits = 0;

    for (path, lang) in files {
        let key = path.to_string_lossy().to_string();
        let meta = fs::metadata(path).map_err(|err| EngineError::Io {
            path: path.clone(),
            source: err,
        })?;
        let mtime_nanos = file_mtime_nanos(&meta);
        let source = fs::read_to_string(path).map_err(|err| EngineError::Io {
            path: path.clone(),
            source: err,
        })?;
        let content_hash = fnv1a_hex(source.as_bytes());

        if let Some(cached) = store.files.get(&key)
            && cached.content_hash == content_hash
        {
            cache_hits += 1;
            continue;
        }

        dirty.push(DirtyFileInput {
            path: path.clone(),
            key,
            language: *lang,
            source,
            content_hash,
            mtime_nanos,
        });
    }

    Ok((dirty, cache_hits))
}

fn update_cross_file_findings(
    store: &mut CacheStore,
    cold_cache: bool,
    changed_nodes: usize,
    invalidated_files: &mut HashSet<String>,
) -> usize {
    if cold_cache {
        store.cross_file_findings = store.graph.scan_all_sources();
        return store
            .graph
            .nodes
            .values()
            .filter(|n| n.is_source || !n.call_sinks.is_empty())
            .count();
    }

    if changed_nodes == 0 && invalidated_files.is_empty() {
        return 0;
    }

    let (affected_sources, new_cross_findings) = store.graph.scan_changed_and_reset();
    for src_id in &affected_sources {
        if let Some(node) = store.graph.nodes.get(src_id) {
            invalidated_files.insert(node.file_path.clone());
        }
    }
    store.evict_cross_file_findings(invalidated_files);
    store.cross_file_findings.extend(new_cross_findings);
    affected_sources.len()
}

fn merge_local_and_cross_findings(store: &CacheStore) -> Vec<Finding> {
    let mut by_key: HashMap<(String, String, usize, usize), Finding> = HashMap::new();

    for entry in store.files.values() {
        for f in &entry.local_findings {
            let key = (
                f.rule_id.clone(),
                f.file_path.clone(),
                f.span.start_byte,
                f.span.end_byte,
            );
            by_key.insert(key, f.clone());
        }
    }

    for f in &store.cross_file_findings {
        let key = (
            f.rule_id.clone(),
            f.file_path.clone(),
            f.span.start_byte,
            f.span.end_byte,
        );
        // Prefer richer multi-hop cross-file traces if the same sink location already exists.
        by_key
            .entry(key)
            .and_modify(|existing| {
                if f.taint_trace.len() > existing.taint_trace.len() {
                    *existing = f.clone();
                }
            })
            .or_insert_with(|| f.clone());
    }

    by_key.into_values().collect()
}

fn finalize_findings(
    raw: Vec<Finding>,
    include_suppressed: bool,
) -> (Vec<Finding>, SeverityCounts) {
    let mut counts = SeverityCounts::default();
    let mut filtered = Vec::new();

    for finding in raw {
        counts.record(finding.severity, finding.suppressed);
        if include_suppressed || !finding.suppressed {
            filtered.push(finding);
        }
    }

    sort_findings(&mut filtered);
    (filtered, counts)
}

fn count_languages(files: &[(PathBuf, Language)]) -> BTreeMap<Language, usize> {
    let mut map = BTreeMap::new();
    for (_, lang) in files {
        *map.entry(*lang).or_insert(0) += 1;
    }
    map
}

fn collect_target_files(target: &Path) -> Result<Vec<(PathBuf, Language)>, EngineError> {
    if target.is_file() {
        return match Language::from_path(target) {
            Some(lang) => Ok(vec![(target.to_path_buf(), lang)]),
            None => Ok(Vec::new()),
        };
    }

    if !target.exists() {
        return Err(EngineError::Io {
            path: target.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "target path does not exist"),
        });
    }

    let mut files = Vec::new();
    let walker = WalkBuilder::new(target)
        .filter_entry(|entry| entry.file_name() != ".aj-gaurd")
        .build();

    for entry in walker.flatten() {
        let path = entry.path();
        if path.is_file()
            && let Some(lang) = Language::from_path(path)
        {
            files.push((path.to_path_buf(), lang));
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.span.start_col.cmp(&b.span.start_col))
    });
}
