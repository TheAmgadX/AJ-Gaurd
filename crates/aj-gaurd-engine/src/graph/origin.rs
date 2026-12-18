use crate::graph::model::ArgTaintOrigin;
use crate::model::{Language, TaintSpec};
use crate::taint::expr::{
    is_call_node, is_pure_constant, is_sanitized_call, matches_any_pattern, matches_source_pattern,
};
use std::collections::HashMap;
use tree_sitter::Node;

pub const MAX_ORIGIN_DEPTH: usize = 4;
pub const MAX_ORIGIN_NODES: usize = 32;

/// Resolve an assignment target key, preserving dotted member paths (e.g. `report.Problems`).
pub(crate) fn extract_var_key(
    node: Node<'_>,
    source: &[u8],
    language: Language,
) -> Option<String> {
    if node.kind() == "identifier" {
        return node.utf8_text(source).ok().map(str::to_string);
    }
    if let Some(dotted) = dotted_chain_text(node, source, language) {
        return Some(dotted);
    }
    first_identifier(node, source)
}

/// Extract the first `identifier` descendant inside `node`.
pub(crate) fn first_identifier(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() == "identifier" {
        return node.utf8_text(source).ok().map(str::to_string);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if let Some(found) = first_identifier(child, source) {
            return Some(found);
        }
    }
    None
}

/// Split a call target `func` node into `(optional_qualifier, method_or_fn_name)`.
pub(crate) fn split_callee(func: Node<'_>, source: &[u8]) -> (Option<String>, String) {
    if let Some(attr) = func
        .child_by_field_name("attribute")
        .or_else(|| func.child_by_field_name("property"))
        .or_else(|| func.child_by_field_name("field"))
    {
        let obj = func
            .child_by_field_name("object")
            .or_else(|| func.child_by_field_name("operand"))
            .and_then(|o| o.utf8_text(source).ok())
            .map(|s| s.trim().to_string());
        let name = attr
            .utf8_text(source)
            .unwrap_or("")
            .trim()
            .to_string();
        return (obj, name);
    }
    let name = func
        .utf8_text(source)
        .unwrap_or("")
        .trim()
        .to_string();
    (None, name)
}

/// Evaluate the bounded `ArgTaintOrigin` of an arbitrary AST expression.
pub(crate) fn eval_origin(
    node: Node<'_>,
    source: &[u8],
    language: Language,
    spec: &TaintSpec,
    var_origins: &HashMap<String, ArgTaintOrigin>,
) -> ArgTaintOrigin {
    if is_pure_constant(node, language) || is_sanitized_call(node, source, spec) {
        return ArgTaintOrigin::Clean;
    }

    if let Ok(text) = node.utf8_text(source)
        && matches_source_pattern(node, text, &spec.sources)
    {
        return ArgTaintOrigin::LocalSource {
            line: node.start_position().row + 1,
            symbol: text.lines().next().unwrap_or(text).trim().to_string(),
        };
    }

    if node.kind() == "identifier"
        && let Ok(name) = node.utf8_text(source)
        && let Some(origin) = var_origins.get(name)
    {
        return origin.clone();
    }

    if let Some(dotted) = dotted_chain_text(node, source, language)
        && let Some(origin) = var_origins.get(&dotted)
    {
        return origin.clone();
    }

    if is_call_node(node, language) {
        if let Some(func) = node.child_by_field_name("function") {
            let (qualifier, callee_name) = split_callee(func, source);
            let mut callee_arg_origins = Vec::new();
            if let Some(args) = node.child_by_field_name("arguments") {
                let mut cursor = args.walk();
                for arg in args.named_children(&mut cursor) {
                    callee_arg_origins.push(eval_origin(arg, source, language, spec, var_origins));
                }
            }
            return eval_call_origin_from_args(
                node,
                func,
                callee_name,
                qualifier,
                callee_arg_origins,
                source,
                language,
                spec,
                var_origins,
            );
        }
        return ArgTaintOrigin::Clean;
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        let origin = eval_origin(child, source, language, spec, var_origins);
        if origin != ArgTaintOrigin::Clean {
            return origin;
        }
    }
    ArgTaintOrigin::Clean
}

/// Derive a call expression's bounded return `ArgTaintOrigin` from pre-evaluated arguments.
#[allow(clippy::too_many_arguments)]
pub(crate) fn eval_call_origin_from_args(
    call_node: Node<'_>,
    func_node: Node<'_>,
    callee_name: String,
    qualifier: Option<String>,
    callee_arg_origins: Vec<ArgTaintOrigin>,
    source: &[u8],
    language: Language,
    spec: &TaintSpec,
    var_origins: &HashMap<String, ArgTaintOrigin>,
) -> ArgTaintOrigin {
    if is_pure_constant(call_node, language) || is_sanitized_call(call_node, source, spec) {
        return ArgTaintOrigin::Clean;
    }

    if let Ok(text) = call_node.utf8_text(source)
        && matches_source_pattern(call_node, text, &spec.sources)
    {
        return ArgTaintOrigin::LocalSource {
            line: call_node.start_position().row + 1,
            symbol: text.lines().next().unwrap_or(text).trim().to_string(),
        };
    }

    if let Some(recv) = func_node
        .child_by_field_name("object")
        .or_else(|| func_node.child_by_field_name("operand"))
    {
        let recv_origin = eval_origin(recv, source, language, spec, var_origins);
        if recv_origin != ArgTaintOrigin::Clean {
            return recv_origin;
        }
    }

    if let Ok(func_text) = func_node.utf8_text(source)
        && matches_any_pattern(func_text, &spec.propagators)
        && let Some(inner) = callee_arg_origins
            .iter()
            .find(|o| **o != ArgTaintOrigin::Clean)
    {
        return inner.clone();
    }

    compact_origin(ArgTaintOrigin::FromCallReturn {
        callee_name,
        qualifier,
        callee_arg_origins,
        line: call_node.start_position().row + 1,
    })
}

/// Bound `ArgTaintOrigin` nesting depth and node count to prevent exponential cloning blowups.
pub(crate) fn compact_origin(origin: ArgTaintOrigin) -> ArgTaintOrigin {
    let (depth, count) = origin_stats(&origin);
    if depth <= MAX_ORIGIN_DEPTH && count <= MAX_ORIGIN_NODES {
        return origin;
    }
    compact_with_budget(origin, MAX_ORIGIN_DEPTH, MAX_ORIGIN_NODES)
}

fn compact_with_budget(
    origin: ArgTaintOrigin,
    max_depth: usize,
    max_nodes: usize,
) -> ArgTaintOrigin {
    let ArgTaintOrigin::FromCallReturn {
        callee_name,
        qualifier,
        callee_arg_origins,
        line,
    } = origin
    else {
        return origin;
    };

    if max_depth == 0 || max_nodes <= 1 {
        return collapse_subtree(ArgTaintOrigin::FromCallReturn {
            callee_name,
            qualifier,
            callee_arg_origins,
            line,
        });
    }

    let non_clean = callee_arg_origins
        .iter()
        .filter(|a| **a != ArgTaintOrigin::Clean)
        .count()
        .max(1);
    let per_child_budget = ((max_nodes - 1) / non_clean).max(1);

    let compacted_args: Vec<ArgTaintOrigin> = callee_arg_origins
        .into_iter()
        .map(|arg| compact_with_budget(arg, max_depth - 1, per_child_budget))
        .collect();

    let candidate = ArgTaintOrigin::FromCallReturn {
        callee_name,
        qualifier,
        callee_arg_origins: compacted_args,
        line,
    };

    let (_, total) = origin_stats(&candidate);
    if total > MAX_ORIGIN_NODES {
        return collapse_subtree(candidate);
    }
    candidate
}

fn collapse_subtree(origin: ArgTaintOrigin) -> ArgTaintOrigin {
    if let Some(src) = find_local_source(&origin) {
        return src;
    }
    if let Some(param) = find_from_param(&origin) {
        return param;
    }
    if let Some(leaf_call) = find_innermost_call_return(&origin) {
        return leaf_call;
    }
    origin
}

fn find_local_source(origin: &ArgTaintOrigin) -> Option<ArgTaintOrigin> {
    match origin {
        ArgTaintOrigin::LocalSource { .. } => Some(origin.clone()),
        ArgTaintOrigin::FromCallReturn {
            callee_arg_origins, ..
        } => callee_arg_origins.iter().find_map(find_local_source),
        ArgTaintOrigin::Clean | ArgTaintOrigin::FromParam(_) => None,
    }
}

fn find_from_param(origin: &ArgTaintOrigin) -> Option<ArgTaintOrigin> {
    match origin {
        ArgTaintOrigin::FromParam(_) => Some(origin.clone()),
        ArgTaintOrigin::FromCallReturn {
            callee_arg_origins, ..
        } => callee_arg_origins.iter().find_map(find_from_param),
        ArgTaintOrigin::Clean | ArgTaintOrigin::LocalSource { .. } => None,
    }
}

fn find_innermost_call_return(origin: &ArgTaintOrigin) -> Option<ArgTaintOrigin> {
    let ArgTaintOrigin::FromCallReturn {
        callee_name,
        qualifier,
        callee_arg_origins,
        line,
    } = origin
    else {
        return None;
    };

    for arg in callee_arg_origins {
        if let Some(deeper) = find_innermost_call_return(arg) {
            return Some(deeper);
        }
    }

    Some(ArgTaintOrigin::FromCallReturn {
        callee_name: callee_name.clone(),
        qualifier: qualifier.clone(),
        callee_arg_origins: Vec::new(),
        line: *line,
    })
}

fn origin_stats(origin: &ArgTaintOrigin) -> (usize, usize) {
    match origin {
        ArgTaintOrigin::FromCallReturn {
            callee_arg_origins, ..
        } => {
            let mut max_child_depth = 0;
            let mut total_nodes = 1;
            for arg in callee_arg_origins {
                let (d, n) = origin_stats(arg);
                max_child_depth = max_child_depth.max(d);
                total_nodes += n;
            }
            (max_child_depth + 1, total_nodes)
        }
        _ => (0, 1),
    }
}

fn dotted_chain_text(node: Node<'_>, source: &[u8], language: Language) -> Option<String> {
    let is_member = matches!(
        (language, node.kind()),
        (Language::Go, "selector_expression")
            | (Language::Python, "attribute")
            | (Language::JavaScript, "member_expression")
            | (Language::C, "field_expression")
    );
    if !is_member {
        return None;
    }

    // Only treat pure `a.b.c` identifier chains as dotted keys (skip calls like `r.URL.Query()`).
    let raw = node.utf8_text(source).ok()?.trim();
    if raw.is_empty()
        || !raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return None;
    }
    Some(raw.to_string())
}
