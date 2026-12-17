use aj_gaurd_engine::{Engine, Language};
use std::path::{Path, PathBuf};

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("rules")
}

#[test]
fn javascript_taint_rules_detect_vulns_and_allow_safe_patterns() {
    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();

    let vuln = r#"
function handle(req, res, db, el) {
    const id = req.query.id;
    db.query(`SELECT * FROM users WHERE id = ${id}`);
    exec("ls " + req.query.dir);
    el.innerHTML = req.body.bio;
    fs.readFile(req.params.file, () => {});
}
"#;
    let findings = engine
        .scan_str(Path::new("app.js"), Language::JavaScript, vuln)
        .unwrap();
    let cwes: Vec<&str> = findings.iter().map(|f| f.cwe_id.as_str()).collect();
    assert!(cwes.contains(&"CWE-89"));
    assert!(cwes.contains(&"CWE-78"));
    assert!(cwes.contains(&"CWE-79"));
    assert!(cwes.contains(&"CWE-22"));

    let safe = r#"
function handle(req, res, db, el) {
    const id = parseInt(req.query.id, 10);
    db.query("SELECT * FROM users WHERE id = ?", [req.query.id]);
    exec("ls -la");
    el.innerHTML = DOMPurify.sanitize(req.body.bio);
    fs.readFile(path.basename(req.params.file), () => {});
}
"#;
    let safe_findings = engine
        .scan_str(Path::new("app.js"), Language::JavaScript, safe)
        .unwrap();
    assert!(
        safe_findings.is_empty(),
        "safe JS calls should yield 0 findings, got: {safe_findings:#?}"
    );
}

#[test]
fn c_taint_rules_detect_format_string_cmdi_sqli_and_path_traversal() {
    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();

    let vuln = r#"
void run(int argc, char **argv, sqlite3 *db) {
    char cmd[256];
    char sql[256];
    char *user = argv[1];
    printf(user);
    fprintf(stderr, user);
    snprintf(cmd, sizeof(cmd), "cat %s", user);
    system(cmd);
    snprintf(sql, sizeof(sql), "SELECT * FROM t WHERE a='%s'", user);
    sqlite3_exec(db, sql, 0, 0, 0);
    fopen(user, "r");
}
"#;
    let findings = engine
        .scan_str(Path::new("vuln.c"), Language::C, vuln)
        .unwrap();
    let cwes: Vec<&str> = findings.iter().map(|f| f.cwe_id.as_str()).collect();
    assert_eq!(cwes.iter().filter(|&&c| c == "CWE-134").count(), 2);
    assert!(cwes.contains(&"CWE-78"));
    assert!(cwes.contains(&"CWE-89"));
    assert!(cwes.contains(&"CWE-22"));

    let safe = r#"
void run(int argc, char **argv, sqlite3 *db) {
    char *user = argv[1];
    printf("%s\n", user);
    fprintf(stderr, "input=%s\n", user);
    system("ls -la");
    sqlite3_exec(db, "SELECT 1;", 0, 0, 0);
    fopen("/etc/hostname", "r");
}
"#;
    let safe_findings = engine
        .scan_str(Path::new("safe.c"), Language::C, safe)
        .unwrap();
    assert!(
        safe_findings.is_empty(),
        "constant format/command/query/path in C should be safe, got: {safe_findings:#?}"
    );
}
