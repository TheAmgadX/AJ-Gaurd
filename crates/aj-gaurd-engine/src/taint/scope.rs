use crate::model::Language;
use tree_sitter::Node;

/// Return `true` if `node` represents a function/method boundary for `language`.
pub fn is_function_node(node: Node<'_>, language: Language) -> bool {
    match language {
        Language::Python => node.kind() == "function_definition",
        Language::JavaScript => matches!(
            node.kind(),
            "function_declaration"
                | "function_expression"
                | "arrow_function"
                | "method_definition"
        ),
        Language::C => node.kind() == "function_definition",
        Language::Go => matches!(
            node.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ),
    }
}

/// Walk up `.parent()` to locate the nearest enclosing function scope, or `root` at top level.
pub fn enclosing_scope<'a>(node: Node<'a>, root: Node<'a>, language: Language) -> Node<'a> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if is_function_node(parent, language) {
            return parent;
        }
        current = parent.parent();
    }
    root
}

/// Extract parameter identifier names and 1-based lines from a function scope node.
pub fn extract_param_names(
    scope: Node<'_>,
    source: &[u8],
    language: Language,
) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let params_node = match language {
        Language::Python | Language::JavaScript | Language::Go => {
            scope.child_by_field_name("parameters")
        }
        Language::C => scope
            .child_by_field_name("declarator")
            .and_then(|d| find_first_kind(d, "parameter_list")),
    };

    if let Some(params) = params_node {
        collect_identifiers(params, source, &mut out);
    } else if language == Language::JavaScript
        && scope.kind() == "arrow_function"
        && let Some(param) = scope.child_by_field_name("parameter")
        && let Ok(name) = param.utf8_text(source)
    {
        out.push((name.to_string(), param.start_position().row + 1));
    }

    out
}

fn find_first_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    if node.kind() == kind {
        return Some(node);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if let Some(found) = find_first_kind(child, kind) {
            return Some(found);
        }
    }
    None
}

fn collect_identifiers(node: Node<'_>, source: &[u8], out: &mut Vec<(String, usize)>) {
    if node.kind() == "identifier"
        && let Ok(name) = node.utf8_text(source)
    {
        out.push((name.to_string(), node.start_position().row + 1));
        return;
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        // Avoid pulling default-value expressions into parameter names.
        if matches!(
            child.kind(),
            "type"
                | "type_identifier"
                | "qualified_type"
                | "pointer_type"
                | "slice_type"
                | "array_type"
                | "map_type"
                | "channel_type"
                | "interface_type"
                | "struct_type"
                | "function_type"
        ) {
            continue;
        }
        collect_identifiers(child, source, out);
    }
}
