pub mod entropy;

use crate::model::{Finding, Language};
use crate::rules::CompiledRule;
use crate::span::build_finding;
use entropy::{is_likely_placeholder, shannon_entropy, unquote_literal};
use std::collections::HashSet;
use streaming_iterator::StreamingIterator;
use tree_sitter::{Node, QueryCursor};

/// Execute a `RuleMode::SecretHeuristic` rule over all matched literal nodes.
#[allow(clippy::too_many_arguments)]
pub fn run_secret_rule(
    compiled: &CompiledRule,
    language: Language,
    file_path: &str,
    source: &str,
    lines: &[&str],
    root: Node<'_>,
    cursor: &mut QueryCursor,
    out: &mut Vec<Finding>,
) {
    let Some(spec) = &compiled.rule.secret_spec else {
        return;
    };

    let mut seen_bytes: HashSet<(usize, usize)> = HashSet::new();
    let mut matches = cursor.matches(&compiled.query, root, source.as_bytes());

    while let Some(m) = matches.next() {
        let report_node = compiled
            .vuln_capture_index
            .and_then(|idx| m.captures().iter().find(|c| c.index == idx))
            .or_else(|| m.captures().first())
            .map(|c| c.node);

        let literal_node = compiled
            .literal_capture_index
            .and_then(|idx| m.captures().iter().find(|c| c.index == idx))
            .map(|c| c.node)
            .or(report_node);

        let (Some(report_node), Some(literal_node)) = (report_node, literal_node) else {
            continue;
        };

        let span_key = (report_node.start_byte(), report_node.end_byte());
        if seen_bytes.contains(&span_key) {
            continue;
        }

        let Ok(raw_text) = literal_node.utf8_text(source.as_bytes()) else {
            continue;
        };
        let value = unquote_literal(raw_text);

        if is_secret_candidate(value, compiled, spec.min_entropy, spec.min_length) {
            seen_bytes.insert(span_key);
            out.push(build_finding(
                &compiled.rule,
                language,
                file_path,
                lines,
                report_node,
                Vec::new(),
            ));
        }
    }
}

fn is_secret_candidate(
    value: &str,
    compiled: &CompiledRule,
    min_entropy: f64,
    min_length: usize,
) -> bool {
    if compiled.secret_patterns.iter().any(|re| re.is_match(value)) {
        return true;
    }

    if value.len() < min_length || is_likely_placeholder(value) {
        return false;
    }

    shannon_entropy(value) >= min_entropy
}
