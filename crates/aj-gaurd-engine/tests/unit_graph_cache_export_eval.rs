use aj_gaurd_engine::cache::hash::fnv1a_hex;
use aj_gaurd_engine::cache::io::{cache_file_path, load_cache, save_cache};
use aj_gaurd_engine::eval::parse_expectations;
use aj_gaurd_engine::graph::extract::extract_file_graph_slice;
use aj_gaurd_engine::{Engine, EngineError, Language, ProjectTaintGraph, evaluate_samples};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tree_sitter::{Parser, QueryCursor};

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join("rules")
}

fn samples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join("samples")
}

fn temp_dir(tag: &str) -> PathBuf {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("aj_gaurd_u4_{tag}_{nonce}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn graph_overlay_and_file_removal_work_without_corrupting_base_graph() {
    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();
    let mut parser = Parser::new();
    let mut cursor = QueryCursor::new();

    let mut graph = ProjectTaintGraph::default();

    let db_src = "def run_sql(cursor, sql):\n    cursor.execute(sql)\n";
    parser.set_language(&Language::Python.ts_language()).unwrap();
    let db_tree = parser.parse(db_src, None).unwrap();
    let db_slice = extract_file_graph_slice(engine.config(), "db.py", Language::Python, db_src, &db_tree, &mut cursor);
    graph.apply_file_slice(db_slice);

    let safe_routes = "from db import run_sql\ndef handle(request, cursor):\n    run_sql(cursor, \"SELECT 1\")\n";
    let safe_tree = parser.parse(safe_routes, None).unwrap();
    let safe_slice = extract_file_graph_slice(engine.config(), "routes.py", Language::Python, safe_routes, &safe_tree, &mut cursor);
    graph.apply_file_slice(safe_slice);
    assert!(graph.scan_all_sources().is_empty());

    // Live overlay introduces vulnerability without mutating `graph`.
    let dirty_routes = "from db import run_sql\ndef handle(request, cursor):\n    uid = request.args.get(\"id\")\n    run_sql(cursor, uid)\n";
    let dirty_tree = parser.parse(dirty_routes, None).unwrap();
    let dirty_slice = extract_file_graph_slice(engine.config(), "routes.py", Language::Python, dirty_routes, &dirty_tree, &mut cursor);
    let overlay_findings = graph.scan_with_overlay(dirty_slice);
    assert_eq!(overlay_findings.len(), 1);
    assert_eq!(overlay_findings[0].cwe_id, "CWE-89");

    // Base graph remains clean!
    assert!(graph.scan_all_sources().is_empty());

    graph.remove_file("db.py");
    assert!(!graph.file_index.contains_key("db.py"));
}

#[test]
fn graph_call_return_sink_and_imports_cover_all_languages() {
    let root = temp_dir("call_ret");
    // Python: read_uid() returns tainted input; handle() passes read_uid() directly into cursor.execute().
    fs::write(
        root.join("src_mod.py"),
        "import os as operating_sys\ndef read_uid(request):\n    return request.args.get(\"id\")\n",
    )
    .unwrap();
    fs::write(
        root.join("caller.py"),
        "from src_mod import read_uid as get_uid\ndef handle(request, cursor):\n    uid = read_uid(request)\n    cursor.execute(uid)\n",
    )
    .unwrap();
    // JS ESM import
    fs::write(
        root.join("esm_helper.js"),
        "export function runEs(cmd) { exec(cmd); }\n",
    )
    .unwrap();
    fs::write(
        root.join("esm_main.js"),
        "import { runEs } from './esm_helper';\nfunction go(req) { runEs(req.query.c); }\n",
    )
    .unwrap();

    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();
    let report = engine.scan_path(&root, false).unwrap();
    fs::remove_dir_all(&root).ok();

    assert!(report.findings.iter().any(|f| f.cwe_id == "CWE-89"));
    assert!(report.findings.iter().any(|f| f.cwe_id == "CWE-78"));
}

#[test]
fn cache_handles_corrupt_files_deletions_single_file_and_suppressed() {
    let root = temp_dir("cache_edge");
    assert_eq!(fnv1a_hex(b"hello").len(), 16);

    // Write corrupt cache file -> `load_cache` gracefully returns `None`.
    fs::create_dir_all(root.join(".aj-gaurd")).unwrap();
    fs::write(cache_file_path(&root), "{corrupt json").unwrap();
    assert!(load_cache(&root, "abc").is_none());

    let db_path = root.join("db.py");
    let routes_path = root.join("routes.py");
    fs::write(&db_path, "def run_sql(cursor, sql):\n    cursor.execute(sql)\n").unwrap();
    fs::write(&routes_path, "from db import run_sql\ndef h(request, cursor):\n    # aj-gaurd-ignore: CWE-999\n    run_sql(cursor, request.args.get(\"id\"))\n").unwrap();

    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();
    let (r1, _) = engine.scan_path_with_stats(&root, false).unwrap();
    assert_eq!(r1.findings.len(), 1);

    // Delete db.py -> scanner cleans deleted file & upstream caller edges.
    fs::remove_file(&db_path).unwrap();
    let (r2, _) = engine.scan_path_with_stats(&root, false).unwrap();
    assert!(r2.findings.is_empty());

    // Single file scan (supported & unsupported) + nonexistent path error.
    let single = engine.scan_path(&routes_path, false).unwrap();
    assert_eq!(single.files_scanned, 1);

    let txt_path = root.join("notes.txt");
    fs::write(&txt_path, "hello").unwrap();
    let unsupported = engine.scan_path(&txt_path, false).unwrap();
    assert_eq!(unsupported.files_scanned, 0);

    assert!(matches!(
        engine.scan_path(&root.join("missing.py"), false),
        Err(EngineError::Io { .. })
    ));

    // Save cache + version mismatch check.
    let mut store = aj_gaurd_engine::CacheStore::new("h1".into());
    store.schema_version = 999;
    save_cache(&root, &store).unwrap();
    assert!(load_cache(&root, "h1").is_none());

    fs::remove_dir_all(&root).ok();
}

#[test]
fn eval_markers_and_full_samples_gate_pass() {
    let exps = parse_expectations(
        Path::new("x.c"),
        "a(); // expect: CWE-89, CWE-78\n/* expect: CWE-120 */\n",
    );
    assert_eq!(exps.len(), 3);
    assert_eq!(exps[0].cwe_id, "CWE-89");
    assert_eq!(exps[1].cwe_id, "CWE-78");
    assert_eq!(exps[2].cwe_id, "CWE-120");

    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();
    let eval = evaluate_samples(&engine, &samples_dir()).unwrap();
    assert!(eval.passed(), "samples gate failed: {eval:#?}");
    assert_eq!(eval.recall_pct, 100.0);
    assert_eq!(eval.precision_pct, 100.0);

    // Missing samples directory returns Io error
    assert!(matches!(
        evaluate_samples(&engine, Path::new("/nonexistent_samples_dir")),
        Err(EngineError::Io { .. })
    ));

    // Failing evaluation report (missed expectation + false positive)
    let bad_samples = temp_dir("bad_eval");
    fs::create_dir_all(bad_samples.join("vulnerable")).unwrap();
    fs::create_dir_all(bad_samples.join("patched")).unwrap();
    fs::write(bad_samples.join("vulnerable/a.py"), "x = 1  # expect: CWE-89\n").unwrap();
    fs::write(bad_samples.join("patched/b.py"), "DEBUG = True\n").unwrap();
    let bad_eval = evaluate_samples(&engine, &bad_samples).unwrap();
    fs::remove_dir_all(&bad_samples).ok();
    assert!(!bad_eval.passed());
    assert_eq!(bad_eval.missed_expectations.len(), 1);
    assert_eq!(bad_eval.false_positives.len(), 1);
}

#[test]
fn chained_reassignments_stay_bounded_and_preserve_taint_and_disambiguate_methods() {
    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();
    let mut parser = Parser::new();
    let mut cursor = QueryCursor::new();
    parser.set_language(&Language::Go.ts_language()).unwrap();

    // 1. Replicate `verify.go` pattern + 30x self-reassignment (`x = combine(x, x, x)`)
    //    which previously grew as 3^30 nodes (> 8 GB RAM).
    let mut go_src = String::from(
        "package main\n\
         import \"database/sql\"\n\
         type A struct{}\n\
         func (a *A) Close() error { return nil }\n\
         type B struct{}\n\
         func (b *B) Close() error { return nil }\n\
         func build(r Report, x string) Report {\n",
    );
    for i in 0..30 {
        go_src.push_str(&format!(
            "    r.Problems = appendProblem(r.Problems, \"lbl{i}\", r.Expected, r.Found)\n"
        ));
    }
    go_src.push_str("    x = combine(x, x, x)\n");
    for _ in 0..25 {
        go_src.push_str("    x = combine(x, x, x)\n");
    }
    go_src.push_str("    return r\n}\n");

    let tree = parser.parse(&go_src, None).unwrap();
    let slice = extract_file_graph_slice(
        engine.config(),
        "bounded.go",
        Language::Go,
        &go_src,
        &tree,
        &mut cursor,
    );

    // Same-file methods with identical names on distinct receivers must not collide.
    let close_nodes: Vec<&str> = slice
        .functions
        .iter()
        .filter(|f| f.name == "Close")
        .map(|f| f.id.as_str())
        .collect();
    assert_eq!(close_nodes.len(), 2);
    assert_ne!(close_nodes[0], close_nodes[1]);

    // Verify bounded origin tree size on `build`.
    fn count_nodes(origin: &aj_gaurd_engine::graph::model::ArgTaintOrigin) -> usize {
        match origin {
            aj_gaurd_engine::graph::model::ArgTaintOrigin::FromCallReturn {
                callee_arg_origins, ..
            } => 1 + callee_arg_origins.iter().map(count_nodes).sum::<usize>(),
            _ => 1,
        }
    }
    let build_fn = slice.functions.iter().find(|f| f.name == "build").unwrap();
    for cs in &build_fn.call_sites {
        for arg in &cs.args {
            assert!(
                count_nodes(arg) <= aj_gaurd_engine::graph::origin::MAX_ORIGIN_NODES,
                "origin tree exceeded cap: {}",
                count_nodes(arg)
            );
        }
    }

    // 2. Verify deep wrapper chain still preserves cross-file `LocalSource` / `is_source` taint.
    let root = temp_dir("deep_wrap");
    fs::write(
        root.join("source.py"),
        "def get_uid(request):\n    return request.args.get(\"id\")\n",
    )
    .unwrap();
    let mut main_py = String::from(
        "from source import get_uid\n\
         def wrap(v):\n    return v\n\
         def run_sql(cursor, sql):\n    cursor.execute(sql)\n\
         def handler(request, cursor):\n    x = get_uid(request)\n",
    );
    for _ in 0..12 {
        main_py.push_str("    x = wrap(x, x)\n");
    }
    main_py.push_str("    run_sql(cursor, x)\n");
    fs::write(root.join("main.py"), main_py).unwrap();

    let report = engine.scan_path(&root, false).unwrap();
    fs::remove_dir_all(&root).ok();
    assert!(
        report.findings.iter().any(|f| f.cwe_id == "CWE-89"),
        "deep wrapper chain should still detect cross-file CWE-89"
    );
}
