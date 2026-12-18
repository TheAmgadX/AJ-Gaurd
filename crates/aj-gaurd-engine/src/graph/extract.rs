use crate::graph::imports::extract_imports;
use crate::graph::model::{
    ArgTaintOrigin, CallReturnSink, CallSite, FileGraphSlice, FunctionNode, ParamSink,
};
use crate::graph::origin::{
    eval_call_origin_from_args, eval_origin, extract_var_key, first_identifier, split_callee,
};
use crate::model::{Language, RuleMode, TaintSpec};
use crate::rules::{CompiledRule, EngineConfig};
use crate::span::{extract_snippet, is_suppressed, node_to_span};
use crate::taint::expr::{is_call_node, is_pure_constant, matches_any_pattern};
use crate::taint::scope::{enclosing_scope, extract_param_names, is_function_node};
use std::collections::{HashMap, HashSet};
use streaming_iterator::StreamingIterator;
use tree_sitter::{Node, QueryCursor, Tree};

/// Extract all function summary nodes, call sites, and imports from a parsed source file.
pub fn extract_file_graph_slice(
    config: &EngineConfig,
    file_path: &str,
    language: Language,
    source: &str,
    tree: &Tree,
    cursor: &mut QueryCursor,
) -> FileGraphSlice {
    let source_bytes = source.as_bytes();
    let lines: Vec<&str> = source.lines().collect();
    let root = tree.root_node();
    let imports = extract_imports(root, source_bytes, language);

    let taint_rules: Vec<&CompiledRule> = config
        .rules_for(language)
        .iter()
        .filter(|r| r.rule.mode == RuleMode::Taint && r.rule.taint_spec.is_some())
        .collect();

    let combined_sources = merge_sources(&taint_rules);
    let combined_propagators = merge_propagators(&taint_rules);
    let combined_sanitizers = merge_sanitizers(&taint_rules);
    let combined_spec = TaintSpec {
        sources: combined_sources,
        propagators: combined_propagators,
        sanitizers: combined_sanitizers,
        sink_arg_indices: Vec::new(),
        safe_if_constant: true,
    };

    let mut scopes = Vec::new();
    collect_function_nodes(root, language, &mut scopes);
    scopes.push(root); // Top-level module scope.

    let mut functions = Vec::new();
    let mut used_ids = HashSet::new();
    for scope in scopes {
        let mut fn_node = build_function_node(
            scope,
            root,
            file_path,
            language,
            source,
            &lines,
            &combined_spec,
            &taint_rules,
            cursor,
        );
        fn_node.id = unique_node_id(&fn_node.id, &mut used_ids);
        functions.push(fn_node);
    }

    FileGraphSlice {
        file_path: file_path.to_string(),
        language,
        imports,
        functions,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_function_node(
    scope: Node<'_>,
    root: Node<'_>,
    file_path: &str,
    language: Language,
    source: &str,
    lines: &[&str],
    combined_spec: &TaintSpec,
    taint_rules: &[&CompiledRule],
    cursor: &mut QueryCursor,
) -> FunctionNode {
    let source_bytes = source.as_bytes();
    let name = if scope.id() == root.id() {
        "<module>".to_string()
    } else {
        extract_fn_name(scope, source_bytes, language).unwrap_or_else(|| "<anon>".to_string())
    };
    let id = format!("{file_path}::{name}");
    let body_hash = compute_scope_hash(scope, root, source_bytes, language);

    let params = if scope.id() == root.id() {
        Vec::new()
    } else {
        extract_param_names(scope, source_bytes, language)
    };
    let param_names: Vec<String> = params.iter().map(|(n, _)| n.clone()).collect();

    let mut var_origins: HashMap<String, ArgTaintOrigin> = HashMap::new();
    for (idx, (param_name, line)) in params.iter().enumerate() {
        let origin = if combined_spec
            .sources
            .iter()
            .any(|s| s.trim() == param_name)
        {
            ArgTaintOrigin::LocalSource {
                line: *line,
                symbol: param_name.clone(),
            }
        } else {
            ArgTaintOrigin::FromParam(idx)
        };
        var_origins.insert(param_name.clone(), origin);
    }

    let mut ctx = ExtractContext {
        source: source_bytes,
        language,
        spec: combined_spec,
        var_origins,
        call_sites: Vec::new(),
        is_source: false,
        source_note: None,
        param_to_return: HashSet::new(),
    };
    walk_fn_body(scope, scope, &mut ctx);

    let (param_sinks, call_sinks) = collect_param_sinks(
        scope,
        root,
        language,
        source,
        lines,
        taint_rules,
        &ctx.var_origins,
        combined_spec,
        cursor,
    );

    let mut param_to_return: Vec<usize> = ctx.param_to_return.into_iter().collect();
    param_to_return.sort_unstable();

    FunctionNode {
        id,
        file_path: file_path.to_string(),
        language,
        name,
        line: scope.start_position().row + 1,
        body_hash,
        changed: true,
        param_names,
        is_source: ctx.is_source,
        source_note: ctx.source_note,
        param_to_return,
        param_sinks,
        call_sinks,
        call_sites: ctx.call_sites,
    }
}

struct ExtractContext<'a> {
    source: &'a [u8],
    language: Language,
    spec: &'a TaintSpec,
    var_origins: HashMap<String, ArgTaintOrigin>,
    call_sites: Vec<CallSite>,
    is_source: bool,
    source_note: Option<(usize, String)>,
    param_to_return: HashSet<usize>,
}

fn walk_fn_body(node: Node<'_>, root_scope: Node<'_>, ctx: &mut ExtractContext<'_>) {
    if node.id() != root_scope.id() && is_function_node(node, ctx.language) {
        return;
    }

    match (ctx.language, node.kind()) {
        (Language::Python, "assignment") | (_, "assignment_expression") => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                process_assignment(lhs, rhs, ctx);
            }
            return;
        }
        (Language::JavaScript, "variable_declarator") => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                process_assignment(lhs, rhs, ctx);
            }
            return;
        }
        (Language::C, "init_declarator") => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("declarator"),
                node.child_by_field_name("value"),
            ) {
                process_assignment(lhs, rhs, ctx);
            }
            return;
        }
        (Language::Go, "short_var_declaration" | "assignment_statement") => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                process_go_binding_list(lhs, rhs, ctx);
            }
            return;
        }
        (Language::Go, "var_spec") => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                process_go_binding_list(lhs, rhs, ctx);
            }
            return;
        }
        (_, "return_statement") => {
            process_return(node, ctx);
            return;
        }
        (Language::Python, "call")
        | (Language::JavaScript | Language::C | Language::Go, "call_expression") => {
            if let Some(call_site) = build_call_site(node, None, ctx) {
                if ctx.language == Language::C {
                    propagate_c_buffer(&call_site, node, ctx);
                }
                ctx.call_sites.push(call_site);
            }
            return;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_fn_body(child, root_scope, ctx);
    }
}

fn process_go_binding_list(lhs_list: Node<'_>, rhs_list: Node<'_>, ctx: &mut ExtractContext<'_>) {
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
        if let Some(rhs) = rhs_nodes.get(idx).or_else(|| rhs_nodes.last()).copied() {
            process_assignment(lhs, rhs, ctx);
        }
    }
}

fn process_assignment(lhs: Node<'_>, rhs: Node<'_>, ctx: &mut ExtractContext<'_>) {
    let Some(var_name) = extract_var_key(lhs, ctx.source, ctx.language) else {
        return;
    };

    if is_call_node(rhs, ctx.language)
        && let Some((call_site, origin)) =
            build_call_site_and_origin(rhs, Some(var_name.clone()), ctx)
    {
        ctx.call_sites.push(call_site);
        update_var_origin(var_name, origin, ctx);
        return;
    }

    let origin = eval_origin(rhs, ctx.source, ctx.language, ctx.spec, &ctx.var_origins);
    update_var_origin(var_name, origin, ctx);
}

fn update_var_origin(name: String, origin: ArgTaintOrigin, ctx: &mut ExtractContext<'_>) {
    if origin == ArgTaintOrigin::Clean {
        ctx.var_origins.remove(&name);
    } else {
        if matches!(origin, ArgTaintOrigin::LocalSource { .. }) {
            ctx.is_source = true;
            if ctx.source_note.is_none()
                && let ArgTaintOrigin::LocalSource { line, ref symbol } = origin
            {
                ctx.source_note = Some((line, symbol.clone()));
            }
        }
        ctx.var_origins.insert(name, origin);
    }
}

fn process_return(ret_node: Node<'_>, ctx: &mut ExtractContext<'_>) {
    let mut cursor = ret_node.walk();
    for child in ret_node.named_children(&mut cursor) {
        match eval_origin(child, ctx.source, ctx.language, ctx.spec, &ctx.var_origins) {
            ArgTaintOrigin::LocalSource { line, symbol } => {
                ctx.is_source = true;
                ctx.source_note.get_or_insert((line, symbol));
            }
            ArgTaintOrigin::FromParam(p) => {
                ctx.param_to_return.insert(p);
            }
            _ => {}
        }
    }
}

fn build_call_site(
    call: Node<'_>,
    assigned_to: Option<String>,
    ctx: &mut ExtractContext<'_>,
) -> Option<CallSite> {
    build_call_site_and_origin(call, assigned_to, ctx).map(|(site, _)| site)
}

fn build_call_site_and_origin(
    call: Node<'_>,
    assigned_to: Option<String>,
    ctx: &mut ExtractContext<'_>,
) -> Option<(CallSite, ArgTaintOrigin)> {
    let func = call.child_by_field_name("function")?;
    let (qualifier, callee_name) = split_callee(func, ctx.source);
    let args_node = call.child_by_field_name("arguments")?;

    let mut args = Vec::new();
    let mut cursor = args_node.walk();
    for arg in args_node.named_children(&mut cursor) {
        let origin = eval_origin(arg, ctx.source, ctx.language, ctx.spec, &ctx.var_origins);
        if let ArgTaintOrigin::LocalSource { line, ref symbol } = origin {
            ctx.is_source = true;
            ctx.source_note.get_or_insert((line, symbol.clone()));
        }
        args.push(origin);
    }

    let call_origin = eval_call_origin_from_args(
        call,
        func,
        callee_name.clone(),
        qualifier.clone(),
        args.clone(),
        ctx.source,
        ctx.language,
        ctx.spec,
        &ctx.var_origins,
    );
    if let ArgTaintOrigin::LocalSource { line, ref symbol } = call_origin {
        ctx.is_source = true;
        ctx.source_note.get_or_insert((line, symbol.clone()));
    }

    let site = CallSite {
        callee_name,
        qualifier,
        line: call.start_position().row + 1,
        assigned_to,
        args,
    };
    Some((site, call_origin))
}

fn propagate_c_buffer(call_site: &CallSite, call: Node<'_>, ctx: &mut ExtractContext<'_>) {
    let Some(args_node) = call.child_by_field_name("arguments") else {
        return;
    };
    let mut cursor = args_node.walk();
    let first_arg = args_node.named_children(&mut cursor).next();
    let Some(dst_name) = first_arg.and_then(|n| first_identifier(n, ctx.source)) else {
        return;
    };

    let src_start = match call_site.callee_name.as_str() {
        "strcpy" | "strncpy" | "strcat" | "strncat" | "memcpy" | "memmove" | "sprintf" => 1,
        "snprintf" => 2,
        "fgets" => {
            if matches_any_pattern("fgets", &ctx.spec.sources) {
                update_var_origin(
                    dst_name,
                    ArgTaintOrigin::LocalSource {
                        line: call_site.line,
                        symbol: "fgets".to_string(),
                    },
                    ctx,
                );
            }
            return;
        }
        _ => return,
    };

    for origin in call_site.args.iter().skip(src_start) {
        if *origin != ArgTaintOrigin::Clean {
            update_var_origin(dst_name, origin.clone(), ctx);
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_param_sinks(
    scope: Node<'_>,
    root: Node<'_>,
    language: Language,
    source: &str,
    lines: &[&str],
    taint_rules: &[&CompiledRule],
    var_origins: &HashMap<String, ArgTaintOrigin>,
    combined_spec: &TaintSpec,
    cursor: &mut QueryCursor,
) -> (Vec<ParamSink>, Vec<CallReturnSink>) {
    let source_bytes = source.as_bytes();
    let mut sinks = Vec::new();
    let mut call_sinks = Vec::new();
    let mut seen: HashSet<(String, usize, usize, usize)> = HashSet::new();
    let mut seen_calls: HashSet<(String, usize, usize)> = HashSet::new();

    let ctx = ExtractContext {
        source: source_bytes,
        language,
        spec: combined_spec,
        var_origins: var_origins.clone(),
        call_sites: Vec::new(),
        is_source: false,
        source_note: None,
        param_to_return: HashSet::new(),
    };

    for compiled in taint_rules {
        let Some(spec) = &compiled.rule.taint_spec else {
            continue;
        };
        let mut matches = cursor.matches(&compiled.query, scope, source_bytes);
        while let Some(m) = matches.next() {
            let Some(report_node) = compiled
                .vuln_capture_index
                .and_then(|idx| m.captures().iter().find(|c| c.index == idx))
                .or_else(|| m.captures().first())
                .map(|c| c.node)
            else {
                continue;
            };

            if enclosing_scope(report_node, root, language).id() != scope.id() {
                continue;
            }

            let explicit_arg = compiled
                .arg_capture_index
                .and_then(|idx| m.captures().iter().find(|c| c.index == idx))
                .map(|c| c.node);

            let targets = sink_targets(report_node, explicit_arg, spec);
            for target in targets {
                if spec.safe_if_constant && is_pure_constant(target, language) {
                    continue;
                }
                let origin = eval_origin(target, ctx.source, ctx.language, ctx.spec, &ctx.var_origins);
                match origin {
                    ArgTaintOrigin::FromParam(param_idx) => {
                        let key = (
                            compiled.rule.id.clone(),
                            report_node.start_byte(),
                            report_node.end_byte(),
                            param_idx,
                        );
                        if !seen.insert(key) {
                            continue;
                        }
                        let span = node_to_span(report_node);
                        let snippet = extract_snippet(lines, span.start_line, span.end_line);
                        let suppressed = is_suppressed(
                            lines,
                            span.start_line,
                            &compiled.rule.cwe_id,
                            &compiled.rule.id,
                        );
                        let sink_symbol = report_node
                            .child_by_field_name("function")
                            .and_then(|f| f.utf8_text(source_bytes).ok())
                            .unwrap_or(&compiled.rule.id)
                            .trim()
                            .to_string();

                        sinks.push(ParamSink {
                            rule_id: compiled.rule.id.clone(),
                            title: compiled.rule.name.clone(),
                            severity: compiled.rule.severity,
                            cwe_id: compiled.rule.cwe_id.clone(),
                            owasp_2025: compiled.rule.owasp_2025.clone(),
                            message: compiled.rule.description.clone(),
                            remediation: compiled.rule.remediation.clone(),
                            span,
                            snippet,
                            suppressed,
                            sink_symbol,
                            param_idx,
                        });
                    }
                    origin @ ArgTaintOrigin::FromCallReturn { .. } => {
                        let key = (
                            compiled.rule.id.clone(),
                            report_node.start_byte(),
                            report_node.end_byte(),
                        );
                        if !seen_calls.insert(key) {
                            continue;
                        }
                        let span = node_to_span(report_node);
                        let snippet = extract_snippet(lines, span.start_line, span.end_line);
                        let suppressed = is_suppressed(
                            lines,
                            span.start_line,
                            &compiled.rule.cwe_id,
                            &compiled.rule.id,
                        );
                        let sink_symbol = report_node
                            .child_by_field_name("function")
                            .and_then(|f| f.utf8_text(source_bytes).ok())
                            .unwrap_or(&compiled.rule.id)
                            .trim()
                            .to_string();

                        call_sinks.push(CallReturnSink {
                            rule_id: compiled.rule.id.clone(),
                            title: compiled.rule.name.clone(),
                            severity: compiled.rule.severity,
                            cwe_id: compiled.rule.cwe_id.clone(),
                            owasp_2025: compiled.rule.owasp_2025.clone(),
                            message: compiled.rule.description.clone(),
                            remediation: compiled.rule.remediation.clone(),
                            span,
                            snippet,
                            suppressed,
                            sink_symbol,
                            origin,
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    (sinks, call_sinks)
}

fn sink_targets<'a>(
    report_node: Node<'a>,
    explicit_arg: Option<Node<'a>>,
    spec: &TaintSpec,
) -> Vec<Node<'a>> {
    if let Some(arg) = explicit_arg {
        return vec![arg];
    }
    if !spec.sink_arg_indices.is_empty()
        && let Some(args_node) = report_node.child_by_field_name("arguments")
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

fn unique_node_id(base_id: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base_id.to_string()) {
        return base_id.to_string();
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base_id}#{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn extract_fn_name(scope: Node<'_>, source: &[u8], language: Language) -> Option<String> {
    match language {
        Language::Python | Language::JavaScript | Language::Go => scope
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(source).ok())
            .map(str::to_string),
        Language::C => scope
            .child_by_field_name("declarator")
            .and_then(|d| first_identifier(d, source)),
    }
}

fn collect_function_nodes<'a>(node: Node<'a>, language: Language, out: &mut Vec<Node<'a>>) {
    if is_function_node(node, language) {
        out.push(node);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_function_nodes(child, language, out);
    }
}

fn compute_scope_hash(scope: Node<'_>, root: Node<'_>, source: &[u8], language: Language) -> String {
    if scope.id() != root.id() {
        return crate::cache::hash::fnv1a_hex(&source[scope.start_byte()..scope.end_byte()]);
    }
    // For the synthetic `<module>` node, hash only top-level statements outside function defs
    // so editing inside a function body never invalidates `<module>`.
    let mut buf = Vec::new();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        if !is_function_node(child, language) {
            buf.extend_from_slice(&source[child.start_byte()..child.end_byte()]);
        }
    }
    crate::cache::hash::fnv1a_hex(&buf)
}

fn merge_sources(rules: &[&CompiledRule]) -> Vec<String> {
    let mut set = HashSet::new();
    for r in rules {
        if let Some(spec) = &r.rule.taint_spec {
            for s in &spec.sources {
                set.insert(s.clone());
            }
        }
    }
    set.into_iter().collect()
}

fn merge_propagators(rules: &[&CompiledRule]) -> Vec<String> {
    let mut set = HashSet::new();
    for r in rules {
        if let Some(spec) = &r.rule.taint_spec {
            for p in &spec.propagators {
                set.insert(p.clone());
            }
        }
    }
    set.into_iter().collect()
}

fn merge_sanitizers(rules: &[&CompiledRule]) -> Vec<String> {
    let mut set = HashSet::new();
    for r in rules {
        if let Some(spec) = &r.rule.taint_spec {
            for s in &spec.sanitizers {
                set.insert(s.clone());
            }
        }
    }
    set.into_iter().collect()
}
