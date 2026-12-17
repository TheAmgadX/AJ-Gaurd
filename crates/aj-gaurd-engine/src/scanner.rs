use crate::error::EngineError;
use crate::model::{Finding, Language, ScanReport, SeverityCounts};
use crate::parser::scan_source_with_scratch;
use crate::rules::EngineConfig;
use chrono::Utc;
use ignore::WalkBuilder;
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tree_sitter::{Parser, QueryCursor};

/// Thread-safe, synchronous SAST engine shared across CLI, LSP, and Web adapters.
pub struct Engine {
    config: Arc<EngineConfig>,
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

    /// Scan a single file or recursively walk a directory (respecting `.gitignore`).
    pub fn scan_path(
        &self,
        target: &Path,
        include_suppressed: bool,
    ) -> Result<ScanReport, EngineError> {
        let started = Instant::now();
        let files = collect_target_files(target)?;

        let mut files_by_language: BTreeMap<Language, usize> = BTreeMap::new();
        for (_, lang) in &files {
            *files_by_language.entry(*lang).or_insert(0) += 1;
        }

        let per_file_results: Vec<Result<Vec<Finding>, EngineError>> = files
            .par_iter()
            .map_init(
                || (Parser::new(), QueryCursor::new()),
                |(parser, cursor), (path, lang)| {
                    let source = fs::read_to_string(path).map_err(|err| EngineError::Io {
                        path: path.clone(),
                        source: err,
                    })?;
                    scan_source_with_scratch(&self.config, path, *lang, &source, parser, cursor)
                },
            )
            .collect();

        let mut all_findings = Vec::new();
        let mut summary_counts = SeverityCounts::default();

        for result in per_file_results {
            for finding in result? {
                summary_counts.record(finding.severity, finding.suppressed);
                if include_suppressed || !finding.suppressed {
                    all_findings.push(finding);
                }
            }
        }

        sort_findings(&mut all_findings);

        Ok(ScanReport {
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            scanned_at: Utc::now().to_rfc3339(),
            target: target.to_string_lossy().to_string(),
            files_scanned: files.len(),
            files_by_language,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_counts,
            findings: all_findings,
        })
    }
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
