use crate::graph::model::{ArgTaintOrigin, FunctionNode, NodeId, ParamSink};
use crate::graph::overlay::GraphView;
use crate::graph::resolve::resolve_callee_id_lookup;
use crate::model::{Finding, TraceStep};
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Debug, Clone)]
struct BfsState {
    node_id: NodeId,
    tainted_param: Option<usize>,
    trace: Vec<TraceStep>,
}

/// Find all upstream `Source` nodes that can reach any `changed == true` node via `reverse_edges`.
pub fn collect_affected_sources(graph: &dyn GraphView) -> Vec<NodeId> {
    let mut visited: HashSet<NodeId> = HashSet::new();
    let mut queue: VecDeque<NodeId> = VecDeque::new();
    let mut sources: HashSet<NodeId> = HashSet::new();

    for id in graph.changed_node_ids() {
        if visited.insert(id.clone()) {
            queue.push_back(id);
        }
    }

    // Walk backward along `reverse_edges` from changed nodes to discover entry sources.
    while let Some(curr) = queue.pop_front() {
        if let Some(node) = graph.get_node(&curr)
            && (node.is_source || !node.call_sinks.is_empty())
        {
            sources.insert(curr.clone());
        }
        for caller in graph.reverse_edges_for(&curr) {
            if visited.insert(caller.clone()) {
                queue.push_back(caller.clone());
            }
        }
    }

    let mut sorted: Vec<NodeId> = sources.into_iter().collect();
    sorted.sort();
    sorted
}

/// Run cycle-safe forward BFS starting from `start_nodes`, emitting multi-hop findings.
pub fn run_bfs_from_sources(graph: &dyn GraphView, start_nodes: &[NodeId]) -> Vec<Finding> {
    let by_name = graph.index_by_name();
    let mut visited: HashSet<(NodeId, Option<usize>)> = HashSet::new();
    let mut queue: VecDeque<BfsState> = VecDeque::new();
    let mut findings = Vec::new();
    let mut seen_findings: HashSet<(String, String, usize, usize)> = HashSet::new();

    for start_id in start_nodes {
        let Some(node) = graph.get_node(start_id) else {
            continue;
        };
        let initial_trace = if let Some((line, symbol)) = &node.source_note {
            vec![TraceStep {
                file_path: node.file_path.clone(),
                line: *line,
                symbol: symbol.clone(),
                note: "untrusted source".to_string(),
            }]
        } else {
            Vec::new()
        };

        if visited.insert((start_id.clone(), None)) {
            queue.push_back(BfsState {
                node_id: start_id.clone(),
                tainted_param: None,
                trace: initial_trace,
            });
        }
    }

    while let Some(state) = queue.pop_front() {
        let Some(node) = graph.get_node(&state.node_id) else {
            continue;
        };

        // 1. Check `call_sinks` (e.g. `cursor.execute(read_uid())` or `cursor.execute(build(uid))`).
        for cs in &node.call_sinks {
            let mut cs_trace = state.trace.clone();
            if resolve_origin_taint(
                node,
                &cs.origin,
                state.tainted_param,
                graph,
                &by_name,
                &mut cs_trace,
                0,
            ) {
                cs_trace.push(TraceStep {
                    file_path: node.file_path.clone(),
                    line: cs.span.start_line,
                    symbol: cs.sink_symbol.clone(),
                    note: format!("reaches {} sink", cs.cwe_id),
                });
                let dedup_key = (
                    cs.rule_id.clone(),
                    node.file_path.clone(),
                    cs.span.start_byte,
                    cs.span.end_byte,
                );
                if seen_findings.insert(dedup_key) {
                    findings.push(Finding {
                        rule_id: cs.rule_id.clone(),
                        title: cs.title.clone(),
                        severity: cs.severity,
                        cwe_id: cs.cwe_id.clone(),
                        owasp_2025: cs.owasp_2025.clone(),
                        language: node.language,
                        file_path: node.file_path.clone(),
                        span: cs.span.clone(),
                        snippet: cs.snippet.clone(),
                        taint_trace: cs_trace,
                        message: cs.message.clone(),
                        remediation: cs.remediation.clone(),
                        suppressed: cs.suppressed,
                        triage: None,
                    });
                }
            }
        }

        // 2. Check `param_sinks` when a caller passed tainted data into `tainted_param`.
        if let Some(p_idx) = state.tainted_param {
            for sink in &node.param_sinks {
                if sink.param_idx == p_idx {
                    let dedup_key = (
                        sink.rule_id.clone(),
                        node.file_path.clone(),
                        sink.span.start_byte,
                        sink.span.end_byte,
                    );
                    if seen_findings.insert(dedup_key) {
                        findings.push(build_param_sink_finding(node, sink, &state.trace));
                    }
                }
            }
        }

        // 3. Propagate taint across outgoing cross-file / cross-function calls.
        let outgoing = graph.outgoing_edges(&state.node_id);
        if outgoing.is_empty() {
            continue;
        }
        for edge in outgoing {
            for (arg_idx, origin) in edge.args.iter().enumerate() {
                let mut hop_trace = state.trace.clone();
                if !resolve_origin_taint(
                    node,
                    origin,
                    state.tainted_param,
                    graph,
                    &by_name,
                    &mut hop_trace,
                    0,
                ) {
                    continue;
                }

                let callee_node = graph.get_node(&edge.callee);
                let callee_name = callee_node.map(|n| n.name.as_str()).unwrap_or("callee");
                hop_trace.push(TraceStep {
                    file_path: node.file_path.clone(),
                    line: edge.line,
                    symbol: format!("{}(arg {})", callee_name, arg_idx),
                    note: format!("passes tainted argument to {callee_name}"),
                });

                if visited.insert((edge.callee.clone(), Some(arg_idx))) {
                    queue.push_back(BfsState {
                        node_id: edge.callee.clone(),
                        tainted_param: Some(arg_idx),
                        trace: hop_trace,
                    });
                }
            }
        }
    }

    findings
}

#[allow(clippy::too_many_arguments)]
fn resolve_origin_taint(
    caller: &FunctionNode,
    origin: &ArgTaintOrigin,
    caller_tainted_param: Option<usize>,
    graph: &dyn GraphView,
    by_name: &HashMap<String, Vec<NodeId>>,
    trace: &mut Vec<TraceStep>,
    depth: usize,
) -> bool {
    if depth > 16 {
        return false;
    }
    match origin {
        ArgTaintOrigin::Clean => false,
        ArgTaintOrigin::LocalSource { line, symbol } => {
            if caller_tainted_param.is_some() {
                return false;
            }
            if trace.is_empty() {
                trace.push(TraceStep {
                    file_path: caller.file_path.clone(),
                    line: *line,
                    symbol: symbol.clone(),
                    note: "untrusted source".to_string(),
                });
            }
            true
        }
        ArgTaintOrigin::FromParam(p) => caller_tainted_param == Some(*p),
        ArgTaintOrigin::FromCallReturn {
            callee_name,
            qualifier,
            callee_arg_origins,
            line,
        } => {
            let imports = graph.imports_for(&caller.file_path);
            let Some(callee_id) = resolve_callee_id_lookup(
                &caller.file_path,
                caller.language,
                callee_name,
                qualifier.as_deref(),
                imports,
                &|id| graph.get_node(id),
                by_name,
            ) else {
                return false;
            };

            let Some(callee) = graph.get_node(&callee_id) else {
                return false;
            };

            if callee.is_source {
                if let Some((src_line, src_sym)) = &callee.source_note {
                    trace.push(TraceStep {
                        file_path: callee.file_path.clone(),
                        line: *src_line,
                        symbol: src_sym.clone(),
                        note: format!("untrusted source returned by {}", callee.name),
                    });
                }
                return true;
            }

            for &ret_param in &callee.param_to_return {
                if let Some(arg_origin) = callee_arg_origins.get(ret_param)
                    && resolve_origin_taint(
                        caller,
                        arg_origin,
                        caller_tainted_param,
                        graph,
                        by_name,
                        trace,
                        depth + 1,
                    )
                {
                    trace.push(TraceStep {
                        file_path: callee.file_path.clone(),
                        line: *line,
                        symbol: callee.name.clone(),
                        note: format!("propagates taint through return of {}", callee.name),
                    });
                    return true;
                }
            }

            false
        }
    }
}

fn build_param_sink_finding(
    node: &FunctionNode,
    sink: &ParamSink,
    prefix_trace: &[TraceStep],
) -> Finding {
    let mut taint_trace = prefix_trace.to_vec();
    taint_trace.push(TraceStep {
        file_path: node.file_path.clone(),
        line: sink.span.start_line,
        symbol: sink.sink_symbol.clone(),
        note: format!("reaches {} sink via parameter {}", sink.cwe_id, sink.param_idx),
    });

    Finding {
        rule_id: sink.rule_id.clone(),
        title: sink.title.clone(),
        severity: sink.severity,
        cwe_id: sink.cwe_id.clone(),
        owasp_2025: sink.owasp_2025.clone(),
        language: node.language,
        file_path: node.file_path.clone(),
        span: sink.span.clone(),
        snippet: sink.snippet.clone(),
        taint_trace,
        message: sink.message.clone(),
        remediation: sink.remediation.clone(),
        suppressed: sink.suppressed,
        triage: None,
    }
}
