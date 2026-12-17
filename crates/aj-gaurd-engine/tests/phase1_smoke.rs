use aj_gaurd_engine::{Engine, Language};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn workspace_rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("rules")
}

#[test]
fn loads_starter_rules_and_detects_python_js_c() {
    let engine = Engine::from_rules_dir(&workspace_rules_dir()).expect("rules should compile");
    assert!(engine.config().rule_count() >= 3);

    // Python: vulnerable vs safe
    let py_vuln = "import requests\nrequests.get('https://example.com', verify=False)\n";
    let py_findings = engine
        .scan_str(Path::new("app.py"), Language::Python, py_vuln)
        .unwrap();
    assert_eq!(py_findings.len(), 1);
    assert_eq!(py_findings[0].cwe_id, "CWE-295");
    assert_eq!(py_findings[0].span.start_line, 2);

    let py_safe = "import requests\nrequests.get('https://example.com', verify=True)\n";
    assert!(
        engine
            .scan_str(Path::new("app.py"), Language::Python, py_safe)
            .unwrap()
            .is_empty()
    );

    // JavaScript: vulnerable vs safe
    let js_vuln = "const out = eval(userInput);\nconst fn2 = new Function('return 1');\n";
    let js_findings = engine
        .scan_str(Path::new("index.js"), Language::JavaScript, js_vuln)
        .unwrap();
    assert_eq!(js_findings.len(), 2);
    assert!(js_findings.iter().all(|f| f.cwe_id == "CWE-94"));

    let js_safe = "const out = JSON.parse(userInput);\n";
    assert!(
        engine
            .scan_str(Path::new("index.js"), Language::JavaScript, js_safe)
            .unwrap()
            .is_empty()
    );

    // C: vulnerable vs safe
    let c_vuln = "void f(char *dst, char *src) { strcpy(dst, src); }\n";
    let c_findings = engine
        .scan_str(Path::new("main.c"), Language::C, c_vuln)
        .unwrap();
    assert_eq!(c_findings.len(), 1);
    assert_eq!(c_findings[0].cwe_id, "CWE-120");

    let c_safe = "void f(char *dst, size_t n, char *src) { snprintf(dst, n, \"%s\", src); }\n";
    assert!(
        engine
            .scan_str(Path::new("main.c"), Language::C, c_safe)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn inline_suppression_works_on_same_and_previous_line() {
    let engine = Engine::from_rules_dir(&workspace_rules_dir()).unwrap();

    let src = "\
void a(char *d, char *s) {
    // aj-gaurd-ignore: CWE-120
    strcpy(d, s);
    strcat(d, s); // aj-gaurd-ignore: C-BUF-001
}
";
    let findings = engine.scan_str(Path::new("sup.c"), Language::C, src).unwrap();
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().all(|f| f.suppressed));
}

#[test]
fn directory_scan_respects_gitignore_and_skips_cache_dir() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let temp_root = std::env::temp_dir().join(format!("aj_gaurd_phase1_{nonce}"));
    fs::create_dir_all(temp_root.join(".aj-gaurd")).unwrap();
    fs::create_dir_all(temp_root.join("ignored_dir")).unwrap();
    fs::write(temp_root.join(".gitignore"), "ignored_dir/\n").unwrap();

    // `ignore` crate honors `.gitignore` inside git repositories.
    fs::create_dir_all(temp_root.join(".git")).unwrap();

    fs::write(
        temp_root.join("main.c"),
        "void f(char *d, char *s) { strcpy(d, s); }\n",
    )
    .unwrap();
    fs::write(
        temp_root.join("ignored_dir/skip.c"),
        "void g(char *d, char *s) { gets(d); }\n",
    )
    .unwrap();
    fs::write(
        temp_root.join(".aj-gaurd/cached.c"),
        "void h(char *d, char *s) { gets(d); }\n",
    )
    .unwrap();

    let engine = Engine::from_rules_dir(&workspace_rules_dir()).unwrap();
    let report = engine.scan_path(&temp_root, false).unwrap();

    fs::remove_dir_all(&temp_root).ok();

    assert_eq!(report.files_scanned, 1);
    assert_eq!(report.findings.len(), 1);
    assert!(report.findings[0].file_path.ends_with("main.c"));
}
