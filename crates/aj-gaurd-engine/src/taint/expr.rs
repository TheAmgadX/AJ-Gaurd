use crate::model::{Language, TaintSpec, TraceStep};
use std::collections::HashMap;
use tree_sitter::Node;

/// Return `true` if `node` is a pure literal constant with no dynamic interpolation.
pub fn is_pure_constant(node: Node<'_>, language: Language) -> bool {
    match language {
        Language::Python => match node.kind() {
            "integer" | "float" | "true" | "false" | "none" => true,
            "string" => !has_child_kind(node, "interpolation"),
            "concatenated_string" => all_children_match(node, |c| is_pure_constant(c, language)),
            _ => false,
        },
        Language::JavaScript => match node.kind() {
            "number" | "true" | "false" | "null" | "undefined" | "string" => true,
            "template_string" => !has_child_kind(node, "template_substitution"),
            _ => false,
        },
        Language::C => match node.kind() {
            "number_literal" | "char_literal" | "true" | "false" | "null" | "string_literal" => {
                true
            }
            "concatenated_string" => all_children_match(node, |c| is_pure_constant(c, language)),
            _ => false,
        },
        Language::Go => matches!(
            node.kind(),
            "int_literal"
                | "float_literal"
                | "imaginary_literal"
                | "rune_literal"
                | "true"
                | "false"
                | "nil"
                | "interpreted_string_literal"
                | "raw_string_literal"
        ),
    }
}

/// Evaluate whether an expression carries untrusted taint (returning its originating step).
pub fn eval_expr_taint(
    node: Node<'_>,
    file_path: &str,
    source: &[u8],
    tainted: &HashMap<String, TraceStep>,
    spec: &TaintSpec,
    language: Language,
) -> Option<TraceStep> {
    if is_pure_constant(node, language) || is_sanitized_call(node, source, spec) {
        return None;
    }

    if let Ok(text) = node.utf8_text(source)
        && matches_source_pattern(node, text, &spec.sources)
    {
        return Some(TraceStep {
            file_path: file_path.to_string(),
            line: node.start_position().row + 1,
            symbol: text.lines().next().unwrap_or(text).trim().to_string(),
            note: "untrusted source".to_string(),
        });
    }

    if node.kind() == "identifier"
        && let Ok(name) = node.utf8_text(source)
        && let Some(step) = tainted.get(name)
    {
        return Some(step.clone());
    }

    // For calls (like `str.format`, `path.join`, `encodeURIComponent`), check argument children
    // and receiver, but avoid recursing into the function identifier itself.
    if is_call_node(node, language) {
        if let Some(args) = node.child_by_field_name("arguments")
            && let Some(step) =
                eval_children_taint(args, file_path, source, tainted, spec, language)
        {
            return Some(step);
        }
        if let Some(func) = node.child_by_field_name("function")
            && let Some(recv) = func
                .child_by_field_name("object")
                .or_else(|| func.child_by_field_name("operand"))
            && let Some(step) =
                eval_expr_taint(recv, file_path, source, tainted, spec, language)
        {
            return Some(step);
        }
        return None;
    }

    eval_children_taint(node, file_path, source, tainted, spec, language)
}

fn eval_children_taint(
    node: Node<'_>,
    file_path: &str,
    source: &[u8],
    tainted: &HashMap<String, TraceStep>,
    spec: &TaintSpec,
    language: Language,
) -> Option<TraceStep> {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if let Some(step) = eval_expr_taint(child, file_path, source, tainted, spec, language) {
            return Some(step);
        }
    }
    None
}

pub fn is_sanitized_call(node: Node<'_>, source: &[u8], spec: &TaintSpec) -> bool {
    if spec.sanitizers.is_empty() {
        return false;
    }
    if matches!(node.kind(), "call" | "call_expression")
        && let Some(func) = node.child_by_field_name("function")
        && let Ok(func_text) = func.utf8_text(source)
    {
        return matches_any_pattern(func_text, &spec.sanitizers);
    }
    false
}

pub fn is_call_node(node: Node<'_>, language: Language) -> bool {
    match language {
        Language::Python => node.kind() == "call",
        Language::JavaScript | Language::C | Language::Go => node.kind() == "call_expression",
    }
}

pub fn matches_source_pattern(node: Node<'_>, text: &str, sources: &[String]) -> bool {
    let compact = text.trim();
    sources.iter().any(|pat| {
        let pat = pat.trim();
        if pat.is_empty() {
            return false;
        }
        if pat.contains('.') || pat.contains('(') {
            compact.starts_with(pat)
        } else {
            node.kind() == "identifier" && compact == pat
        }
    })
}

pub fn matches_any_pattern(text: &str, patterns: &[String]) -> bool {
    let compact = text.trim();
    patterns.iter().any(|pat| {
        let pat = pat.trim();
        !pat.is_empty() && compact.contains(pat)
    })
}

fn has_child_kind(node: Node<'_>, kind: &str) -> bool {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).any(|c| {
        c.kind() == kind || (c.named_child_count() > 0 && has_child_kind(c, kind))
    })
}

fn all_children_match<F>(node: Node<'_>, pred: F) -> bool
where
    F: Fn(Node<'_>) -> bool,
{
    let mut cursor = node.walk();
    node.named_children(&mut cursor).all(pred)
}
