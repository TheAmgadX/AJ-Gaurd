use crate::error::EngineError;
use crate::model::{Finding, Language, RuleMode};
use crate::rules::{CompiledRule, EngineConfig};
use crate::secrets::run_secret_rule;
use crate::span::build_finding;
use crate::taint::run_taint_rule;
use std::collections::HashSet;
use std::path::Path;
use streaming_iterator::StreamingIterator;
use tree_sitter::{Node, Parser, QueryCursor};

/// Scan a single in-memory source string with a caller-owned `Parser` and `QueryCursor`.
///
/// Keeping `Parser` and `QueryCursor` per worker/thread avoids sharing mutable
/// Tree-sitter state across threads.
pub fn scan_source_with_scratch(
    config: &EngineConfig,
    file_path: &Path,
    language: Language,
    source: &str,
    parser: &mut Parser,
    cursor: &mut QueryCursor,
) -> Result<Vec<Finding>, EngineError> {
    parser
        .set_language(&language.ts_language())
        .map_err(|source_err| EngineError::ParserLanguage {
            language: language.as_str().to_string(),
            source: source_err,
        })?;

    let tree = parser
        .parse(source, None)
        .ok_or_else(|| EngineError::ParseFailed {
            path: file_path.to_path_buf(),
        })?;

    let lines: Vec<&str> = source.lines().collect();
    let display_path = file_path.to_string_lossy().to_string();
    let root = tree.root_node();
    let mut findings = Vec::new();

    for compiled in config.rules_for(language) {
        match compiled.rule.mode {
            RuleMode::QueryOnly => run_query_rule(
                compiled,
                language,
                &display_path,
                source,
                &lines,
                root,
                cursor,
                &mut findings,
            ),
            RuleMode::Taint => run_taint_rule(
                compiled,
                language,
                &display_path,
                source,
                &lines,
                root,
                cursor,
                &mut findings,
            ),
            RuleMode::SecretHeuristic => run_secret_rule(
                compiled,
                language,
                &display_path,
                source,
                &lines,
                root,
                cursor,
                &mut findings,
            ),
        }
    }

    Ok(findings)
}

#[allow(clippy::too_many_arguments)]
fn run_query_rule(
    compiled: &CompiledRule,
    language: Language,
    file_path: &str,
    source: &str,
    lines: &[&str],
    root: Node<'_>,
    cursor: &mut QueryCursor,
    out: &mut Vec<Finding>,
) {
    let mut seen_bytes: HashSet<(usize, usize)> = HashSet::new();
    let mut matches = cursor.matches(&compiled.query, root, source.as_bytes());
    while let Some(m) = matches.next() {
        let target_capture = compiled
            .vuln_capture_index
            .and_then(|idx| m.captures().iter().find(|c| c.index == idx))
            .or_else(|| m.captures().first());

        let Some(capture) = target_capture else {
            continue;
        };

        let span_key = (capture.node.start_byte(), capture.node.end_byte());
        if seen_bytes.insert(span_key) {
            out.push(build_finding(
                &compiled.rule,
                language,
                file_path,
                lines,
                capture.node,
                Vec::new(),
            ));
        }
    }
}
