use crate::model::{Finding, Language, Rule, TextSpan, TraceStep};
use tree_sitter::Node;

/// Build a `TextSpan` from a Tree-sitter AST node.
pub fn node_to_span(node: Node<'_>) -> TextSpan {
    let start = node.start_position();
    let end = node.end_position();
    TextSpan {
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_line: start.row + 1,
        start_col: start.column + 1,
        end_line: end.row + 1,
        end_col: end.column + 1,
    }
}

/// Extract 1-based inclusive line slice for a finding's snippet.
pub fn extract_snippet(lines: &[&str], start_line: usize, end_line: usize) -> String {
    if lines.is_empty() || start_line == 0 {
        return String::new();
    }
    let from = start_line.saturating_sub(1).min(lines.len().saturating_sub(1));
    let to = end_line.saturating_sub(1).min(lines.len().saturating_sub(1));
    lines[from..=to].join("\n")
}

/// Checks same-line or immediately preceding-line `aj-gaurd-ignore: <CWE|RULE-ID>` comments.
pub fn is_suppressed(lines: &[&str], start_line: usize, cwe_id: &str, rule_id: &str) -> bool {
    let check_line = |line_num_1_based: usize| -> bool {
        if line_num_1_based == 0 || line_num_1_based > lines.len() {
            return false;
        }
        let line = lines[line_num_1_based - 1];
        let Some(pos) = line.find("aj-gaurd-ignore:") else {
            return false;
        };
        let targets = &line[pos + "aj-gaurd-ignore:".len()..];
        targets
            .split([',', ' ', '\t'])
            .map(str::trim)
            .filter(|tok| !tok.is_empty())
            .any(|tok| tok.eq_ignore_ascii_case(cwe_id) || tok.eq_ignore_ascii_case(rule_id))
    };

    check_line(start_line) || check_line(start_line.saturating_sub(1))
}

/// Construct a `Finding` consistently across query, taint, and secret scanners.
pub fn build_finding(
    rule: &Rule,
    language: Language,
    file_path: &str,
    lines: &[&str],
    node: Node<'_>,
    taint_trace: Vec<TraceStep>,
) -> Finding {
    let span = node_to_span(node);
    let snippet = extract_snippet(lines, span.start_line, span.end_line);
    let suppressed = is_suppressed(lines, span.start_line, &rule.cwe_id, &rule.id);

    Finding {
        rule_id: rule.id.clone(),
        title: rule.name.clone(),
        severity: rule.severity,
        cwe_id: rule.cwe_id.clone(),
        owasp_2025: rule.owasp_2025.clone(),
        language,
        file_path: file_path.to_string(),
        span,
        snippet,
        taint_trace,
        message: rule.description.clone(),
        remediation: rule.remediation.clone(),
        suppressed,
        triage: None,
    }
}
