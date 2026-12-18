use crate::graph::model::ImportRef;
use crate::model::Language;
use tree_sitter::Node;

/// Extract import / require / include references from a file's syntax tree.
pub fn extract_imports(root: Node<'_>, source: &[u8], language: Language) -> Vec<ImportRef> {
    let mut out = Vec::new();
    let mut cursor = root.walk();

    for child in root.named_children(&mut cursor) {
        match language {
            Language::Python => collect_python_import(child, source, &mut out),
            Language::JavaScript => collect_js_import(child, source, &mut out),
            Language::C => collect_c_include(child, source, &mut out),
            Language::Go => collect_go_import(child, source, &mut out),
        }
    }
    out
}

fn collect_python_import(node: Node<'_>, source: &[u8], out: &mut Vec<ImportRef>) {
    match node.kind() {
        "import_statement" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if let Ok(text) = child.utf8_text(source) {
                    let module_hint = text.split(" as ").next().unwrap_or(text).trim().to_string();
                    out.push(ImportRef {
                        module_hint,
                        symbol: None,
                    });
                }
            }
        }
        "import_from_statement" => {
            let module_hint = node
                .child_by_field_name("module_name")
                .and_then(|n| n.utf8_text(source).ok())
                .unwrap_or("")
                .trim()
                .to_string();
            let mut cursor = node.walk();
            for child in node.children_by_field_name("name", &mut cursor) {
                if let Ok(sym) = child.utf8_text(source) {
                    let sym_name = sym.split(" as ").next().unwrap_or(sym).trim().to_string();
                    out.push(ImportRef {
                        module_hint: module_hint.clone(),
                        symbol: Some(sym_name),
                    });
                }
            }
        }
        _ => {}
    }
}

fn collect_js_import(node: Node<'_>, source: &[u8], out: &mut Vec<ImportRef>) {
    if node.kind() == "import_statement" {
        let module_hint = node
            .child_by_field_name("source")
            .and_then(|n| n.utf8_text(source).ok())
            .map(strip_quotes)
            .unwrap_or_default();
        if !module_hint.is_empty() {
            out.push(ImportRef {
                module_hint,
                symbol: None,
            });
        }
        return;
    }

    // Handle `const db = require("./db")` or `const { runSql } = require("./db")`.
    if matches!(node.kind(), "lexical_declaration" | "variable_declaration") {
        let Ok(text) = node.utf8_text(source) else {
            return;
        };
        if let Some(req_pos) = text.find("require(") {
            let after = &text[req_pos + "require(".len()..];
            if let Some(end_paren) = after.find(')') {
                let module_hint = strip_quotes(&after[..end_paren]);
                if !module_hint.is_empty() {
                    out.push(ImportRef {
                        module_hint,
                        symbol: None,
                    });
                }
            }
        }
    }
}

fn collect_c_include(node: Node<'_>, source: &[u8], out: &mut Vec<ImportRef>) {
    if node.kind() != "preproc_include" {
        return;
    }
    if let Some(path_node) = node.child_by_field_name("path")
        && let Ok(text) = path_node.utf8_text(source)
    {
        let cleaned = text.trim().trim_matches(|c| c == '"' || c == '<' || c == '>');
        if !cleaned.is_empty() {
            out.push(ImportRef {
                module_hint: cleaned.to_string(),
                symbol: None,
            });
        }
    }
}

fn collect_go_import(node: Node<'_>, source: &[u8], out: &mut Vec<ImportRef>) {
    if node.kind() != "import_declaration" {
        return;
    }
    let mut stack = vec![node];
    while let Some(curr) = stack.pop() {
        if curr.kind() == "import_spec" {
            if let Some(path_node) = curr.child_by_field_name("path")
                && let Ok(text) = path_node.utf8_text(source)
            {
                let module_hint = strip_quotes(text);
                if !module_hint.is_empty() {
                    out.push(ImportRef {
                        module_hint,
                        symbol: None,
                    });
                }
            }
            continue;
        }
        let mut cursor = curr.walk();
        for child in curr.named_children(&mut cursor) {
            stack.push(child);
        }
    }
}

fn strip_quotes(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| c == '\'' || c == '"' || c == '`')
        .to_string()
}
