pub mod expr;
pub mod scope;
pub mod tracker;

use crate::model::{Finding, Language, TaintSpec, TraceStep};
use crate::rules::CompiledRule;
use crate::span::build_finding;
use expr::{eval_expr_taint, is_pure_constant};
use scope::enclosing_scope;
use std::collections::HashSet;
use streaming_iterator::StreamingIterator;
use tree_sitter::{Node, QueryCursor};
use tracker::analyze_scope_taint;

/// Execute a `RuleMode::Taint` rule using intra-procedural taint tracking.
#[allow(clippy::too_many_arguments)]
pub fn run_taint_rule(
    compiled: &CompiledRule,
    language: Language,
    file_path: &str,
    source: &str,
    lines: &[&str],
    root: Node<'_>,
    cursor: &mut QueryCursor,
    out: &mut Vec<Finding>,
) {
    let Some(spec) = &compiled.rule.taint_spec else {
        return;
    };

    let source_bytes = source.as_bytes();
    let mut seen_bytes: HashSet<(usize, usize)> = HashSet::new();
    let mut matches = cursor.matches(&compiled.query, root, source_bytes);

    while let Some(m) = matches.next() {
        let report_node = compiled
            .vuln_capture_index
            .and_then(|idx| m.captures().iter().find(|c| c.index == idx))
            .or_else(|| m.captures().first())
            .map(|c| c.node);

        let Some(report_node) = report_node else {
            continue;
        };

        let span_key = (report_node.start_byte(), report_node.end_byte());
        if seen_bytes.contains(&span_key) {
            continue;
        }

        let explicit_arg = compiled
            .arg_capture_index
            .and_then(|idx| m.captures().iter().find(|c| c.index == idx))
            .map(|c| c.node);

        let targets = collect_sink_targets(report_node, explicit_arg, spec);
        if targets.is_empty() {
            continue;
        }

        let scope = enclosing_scope(report_node, root, language);
        let tainted = analyze_scope_taint(
            scope,
            file_path,
            source_bytes,
            spec,
            language,
            report_node.start_byte(),
        );

        for target in targets {
            if spec.safe_if_constant && is_pure_constant(target, language) {
                continue;
            }
            if let Some(origin) =
                eval_expr_taint(target, file_path, source_bytes, &tainted, spec, language)
            {
                seen_bytes.insert(span_key);
                let sink_step = TraceStep {
                    file_path: file_path.to_string(),
                    line: report_node.start_position().row + 1,
                    symbol: target_label(report_node, source_bytes),
                    note: format!("reaches {} sink", compiled.rule.cwe_id),
                };
                out.push(build_finding(
                    &compiled.rule,
                    language,
                    file_path,
                    lines,
                    report_node,
                    vec![origin, sink_step],
                ));
                break;
            }
        }
    }
}

fn collect_sink_targets<'a>(
    report_node: Node<'a>,
    explicit_arg: Option<Node<'a>>,
    spec: &TaintSpec,
) -> Vec<Node<'a>> {
    if let Some(arg) = explicit_arg {
        return vec![arg];
    }

    if !spec.sink_arg_indices.is_empty()
        && let Some(args_node) = find_arguments_node(report_node)
    {
        let mut cursor = args_node.walk();
        let all_args: Vec<Node<'a>> = args_node.named_children(&mut cursor).collect();
        return spec
            .sink_arg_indices
            .iter()
            .filter_map(|&idx| all_args.get(idx).copied())
            .collect();
    }

    vec![report_node]
}

fn find_arguments_node(node: Node<'_>) -> Option<Node<'_>> {
    if let Some(args) = node.child_by_field_name("arguments") {
        return Some(args);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if matches!(child.kind(), "argument_list" | "arguments") {
            return Some(child);
        }
    }
    None
}

fn target_label(node: Node<'_>, source: &[u8]) -> String {
    node.child_by_field_name("function")
        .and_then(|f| f.utf8_text(source).ok())
        .or_else(|| node.utf8_text(source).ok())
        .map(|s| s.lines().next().unwrap_or(s).trim().to_string())
        .unwrap_or_else(|| "sink".to_string())
}
