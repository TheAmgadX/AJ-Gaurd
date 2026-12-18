use aj_gaurd_engine::{Engine, EngineConfig, Rule};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("rules")
}

fn temp_project(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("aj_gaurd_p3_{name}_{nonce}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cross_file_python_js_c_and_cycle_termination() {
    let root = temp_project("cross_file");

    // 1. Python: routes.py -> builder.py (param->return) -> db.py (param->sink)
    fs::write(
        root.join("db.py"),
        "def run_sql(cursor, sql):\n    cursor.execute(sql)\n",
    )
    .unwrap();
    fs::write(
        root.join("builder.py"),
        "def build_query(uid):\n    return f\"SELECT * FROM users WHERE id = {uid}\"\n",
    )
    .unwrap();
    fs::write(
        root.join("routes.py"),
        "from builder import build_query\nfrom db import run_sql\n\ndef handle(request, cursor):\n    uid = request.args.get(\"id\")\n    q = build_query(uid)\n    run_sql(cursor, q)\n",
    )
    .unwrap();

    // 2. JavaScript: controller.js -> shell_helper.js
    fs::write(
        root.join("shell_helper.js"),
        "const { exec } = require('child_process');\nfunction runCmd(cmd) {\n    exec(\"ls \" + cmd);\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("controller.js"),
        "const helper = require('./shell_helper');\nfunction endpoint(req) {\n    const dir = req.query.dir;\n    helper.runCmd(dir);\n}\n",
    )
    .unwrap();

    // 3. C: main.c -> exec_helper.c
    fs::write(
        root.join("exec_helper.h"),
        "void run_system(char *cmd);\n",
    )
    .unwrap();
    fs::write(
        root.join("exec_helper.c"),
        "#include \"exec_helper.h\"\nvoid run_system(char *cmd) {\n    system(cmd);\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("main.c"),
        "#include \"exec_helper.h\"\nint main(int argc, char **argv) {\n    char *user = argv[1];\n    run_system(user);\n    return 0;\n}\n",
    )
    .unwrap();

    // 4. Recursive cycle: a() -> b() -> a() must terminate cleanly.
    fs::write(
        root.join("cycle.py"),
        "def a(request):\n    x = request.args.get(\"k\")\n    b(x)\n\ndef b(v):\n    a(v)\n",
    )
    .unwrap();

    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();
    let report = engine.scan_path(&root, false).unwrap();
    fs::remove_dir_all(&root).ok();

    let sqli = report
        .findings
        .iter()
        .find(|f| f.cwe_id == "CWE-89" && f.file_path.ends_with("db.py"));
    assert!(sqli.is_some(), "expected cross-file CWE-89 in db.py, got: {:#?}", report.findings);
    assert!(sqli.unwrap().taint_trace.len() >= 2);

    let js_cmdi = report
        .findings
        .iter()
        .find(|f| f.cwe_id == "CWE-78" && f.file_path.ends_with("shell_helper.js"));
    assert!(js_cmdi.is_some(), "expected cross-file CWE-78 in shell_helper.js");

    let c_cmdi = report
        .findings
        .iter()
        .find(|f| f.cwe_id == "CWE-78" && f.file_path.ends_with("exec_helper.c"));
    assert!(c_cmdi.is_some(), "expected cross-file CWE-78 in exec_helper.c");
}

#[test]
fn persistent_cache_and_node_changed_incremental_bfs() {
    let root = temp_project("cache_inc");

    fs::write(
        root.join("db.py"),
        "def untouched_helper():\n    return 42\n\ndef run_sql(cursor, sql):\n    cursor.execute(sql)\n",
    )
    .unwrap();
    fs::write(
        root.join("routes.py"),
        "from db import run_sql\n\ndef handle(request, cursor):\n    uid = request.args.get(\"id\")\n    run_sql(cursor, uid)\n",
    )
    .unwrap();
    fs::write(
        root.join("unrelated.py"),
        "def ok():\n    return 1\n",
    )
    .unwrap();

    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();

    // Scan 1: cold cache parses all 3 files and detects cross-file CWE-89.
    let (r1, s1) = engine.scan_path_with_stats(&root, false).unwrap();
    assert!(root.join(".aj-gaurd/cache.json").exists());
    assert_eq!(s1.files_total, 3);
    assert_eq!(s1.cache_hits, 0);
    assert_eq!(s1.files_reparsed, 3);
    assert_eq!(r1.findings.len(), 1);
    assert_eq!(r1.findings[0].cwe_id, "CWE-89");

    // Scan 2: warm cache with no edits skips all parsing and BFS.
    let (r2, s2) = engine.scan_path_with_stats(&root, false).unwrap();
    assert_eq!(s2.cache_hits, 3);
    assert_eq!(s2.files_reparsed, 0);
    assert_eq!(s2.changed_nodes, 0);
    assert_eq!(s2.affected_sources_scanned, 0);
    assert_eq!(r2.findings.len(), 1);

    // Scan 3: fix ONLY `run_sql` inside `db.py` (`untouched_helper` stays unchanged).
    fs::write(
        root.join("db.py"),
        "def untouched_helper():\n    return 42\n\ndef run_sql(cursor, sql):\n    cursor.execute(\"SELECT * FROM users WHERE id = %s\", (sql,))\n",
    )
    .unwrap();
    let (r3, s3) = engine.scan_path_with_stats(&root, false).unwrap();
    assert_eq!(s3.cache_hits, 2);
    assert_eq!(s3.files_reparsed, 1);
    assert_eq!(s3.changed_nodes, 1, "only run_sql should be marked changed");
    assert!(s3.affected_sources_scanned >= 1);
    assert!(
        r3.findings.is_empty(),
        "fixing db.py must evict stale cross-file CWE-89, got: {:#?}",
        r3.findings
    );

    // Scan 4: changing rules_hash invalidates cache cleanly.
    let rules: Vec<Rule> = vec![];
    let empty_cfg = EngineConfig::from_rules(rules, "different_rules_hash".into()).unwrap();
    let engine_new_rules = Engine::new(empty_cfg);
    let (_r4, s4) = engine_new_rules.scan_path_with_stats(&root, false).unwrap();
    assert_eq!(s4.cache_hits, 0);
    assert_eq!(s4.files_reparsed, 3);

    fs::remove_dir_all(&root).ok();
}
