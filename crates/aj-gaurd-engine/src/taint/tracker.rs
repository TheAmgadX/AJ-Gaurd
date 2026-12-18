use crate::model::{Language, TaintSpec, TraceStep};
use crate::taint::expr::{eval_expr_taint, matches_any_pattern};
use crate::taint::scope::{extract_param_names, is_function_node};
use std::collections::HashMap;
use tree_sitter::Node;

/// Track tainted variables forward through a single function (or module) scope up to `stop_byte`.
pub fn analyze_scope_taint(
    scope: Node<'_>,
    file_path: &str,
    source: &[u8],
    spec: &TaintSpec,
    language: Language,
    stop_byte: usize,
) -> HashMap<String, TraceStep> {
    let mut tainted: HashMap<String, TraceStep> = HashMap::new();
    seed_source_params(scope, file_path, source, spec, language, &mut tainted);

    walk_statements(
        scope,
        scope,
        file_path,
        source,
        spec,
        language,
        stop_byte,
        &mut tainted,
    );
    tainted
}

fn seed_source_params(
    scope: Node<'_>,
    file_path: &str,
    source: &[u8],
    spec: &TaintSpec,
    language: Language,
    tainted: &mut HashMap<String, TraceStep>,
) {
    for (param_name, line) in extract_param_names(scope, source, language) {
        if spec
            .sources
            .iter()
            .any(|src| src.trim() == param_name)
        {
            tainted.insert(
                param_name.clone(),
                TraceStep {
                    file_path: file_path.to_string(),
                    line,
                    symbol: param_name,
                    note: "tainted entry parameter".to_string(),
                },
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_statements(
    node: Node<'_>,
    root_scope: Node<'_>,
    file_path: &str,
    source: &[u8],
    spec: &TaintSpec,
    language: Language,
    stop_byte: usize,
    tainted: &mut HashMap<String, TraceStep>,
) {
    if node.start_byte() >= stop_byte {
        return;
    }

    // Do not bleed nested function definitions into the outer scope.
    if node.id() != root_scope.id() && is_function_node(node, language) {
        return;
    }

    match (language, node.kind()) {
        (Language::Python, "assignment") | (_, "assignment_expression") => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                update_binding(lhs, rhs, file_path, source, spec, language, tainted);
            }
            return;
        }
        (Language::JavaScript, "variable_declarator") => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                update_binding(lhs, rhs, file_path, source, spec, language, tainted);
            }
            return;
        }
        (Language::C, "init_declarator") => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("declarator"),
                node.child_by_field_name("value"),
            ) {
                update_binding(lhs, rhs, file_path, source, spec, language, tainted);
            }
            return;
        }
        (Language::C, "call_expression") => {
            handle_c_buffer_call(node, file_path, source, spec, tainted);
            return;
        }
        (Language::Go, "short_var_declaration" | "assignment_statement") => {
            if let (Some(lhs_list), Some(rhs_list)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                update_go_binding_list(lhs_list, rhs_list, file_path, source, spec, tainted);
            }
            return;
        }
        (Language::Go, "var_spec") => {
            if let (Some(lhs), Some(rhs_list)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                update_go_binding_list(lhs, rhs_list, file_path, source, spec, tainted);
            }
            return;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_statements(
            child,
            root_scope,
            file_path,
            source,
            spec,
            language,
            stop_byte,
            tainted,
        );
    }
}

fn update_go_binding_list(
    lhs_list: Node<'_>,
    rhs_list: Node<'_>,
    file_path: &str,
    source: &[u8],
    spec: &TaintSpec,
    tainted: &mut HashMap<String, TraceStep>,
) {
    let mut lhs_nodes = Vec::new();
    if lhs_list.kind() == "expression_list" {
        let mut cursor = lhs_list.walk();
        lhs_nodes.extend(lhs_list.named_children(&mut cursor));
    } else {
        lhs_nodes.push(lhs_list);
    }

    let mut rhs_nodes = Vec::new();
    if rhs_list.kind() == "expression_list" {
        let mut cursor = rhs_list.walk();
        rhs_nodes.extend(rhs_list.named_children(&mut cursor));
    } else {
        rhs_nodes.push(rhs_list);
    }

    for (idx, lhs) in lhs_nodes.into_iter().enumerate() {
        let rhs = rhs_nodes.get(idx).or_else(|| rhs_nodes.last()).copied();
        if let Some(rhs_node) = rhs {
            update_binding(lhs, rhs_node, file_path, source, spec, Language::Go, tainted);
        }
    }
}

fn update_binding(
    lhs: Node<'_>,
    rhs: Node<'_>,
    file_path: &str,
    source: &[u8],
    spec: &TaintSpec,
    language: Language,
    tainted: &mut HashMap<String, TraceStep>,
) {
    let Some(var_name) = extract_lhs_identifier(lhs, source) else {
        return;
    };

    if let Some(origin) = eval_expr_taint(rhs, file_path, source, tainted, spec, language) {
        tainted.insert(var_name, origin);
    } else {
        // Reassigning a constant or sanitized expression clears prior taint.
        tainted.remove(&var_name);
    }
}

/// Propagate taint across C buffer-mutating functions like `strcpy`, `strcat`, `sprintf`, `fgets`.
fn handle_c_buffer_call(
    call: Node<'_>,
    file_path: &str,
    source: &[u8],
    spec: &TaintSpec,
    tainted: &mut HashMap<String, TraceStep>,
) {
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    let Ok(fn_name) = func.utf8_text(source) else {
        return;
    };
    let Some(args) = call.child_by_field_name("arguments") else {
        return;
    };

    let mut cursor = args.walk();
    let arg_nodes: Vec<Node<'_>> = args.named_children(&mut cursor).collect();
    let Some(dst_node) = arg_nodes.first().copied() else {
        return;
    };
    let Some(dst_name) = extract_lhs_identifier(dst_node, source) else {
        return;
    };

    let src_start_idx = match fn_name {
        "strcpy" | "strncpy" | "strcat" | "strncat" | "memcpy" | "memmove" | "sprintf" => 1,
        "snprintf" => 2,
        "fgets" => {
            if matches_any_pattern("fgets", &spec.sources) {
                tainted.insert(
                    dst_name,
                    TraceStep {
                        file_path: file_path.to_string(),
                        line: call.start_position().row + 1,
                        symbol: "fgets".to_string(),
                        note: "untrusted source".to_string(),
                    },
                );
            }
            return;
        }
        _ => return,
    };

    for &src_node in arg_nodes.iter().skip(src_start_idx) {
        if let Some(origin) =
            eval_expr_taint(src_node, file_path, source, tainted, spec, Language::C)
        {
            tainted.insert(dst_name, origin);
            return;
        }
    }
}

fn extract_lhs_identifier(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() == "identifier" {
        return node.utf8_text(source).ok().map(str::to_string);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if let Some(found) = extract_lhs_identifier(child, source) {
            return Some(found);
        }
    }
    None
}
