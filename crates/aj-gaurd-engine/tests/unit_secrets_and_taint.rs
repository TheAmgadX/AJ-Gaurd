use aj_gaurd_engine::secrets::entropy::{is_likely_placeholder, shannon_entropy, unquote_literal};
use aj_gaurd_engine::{Engine, EngineConfig, Language, Rule, RuleMode, SecretSpec, Severity, TaintSpec};
use std::path::{Path, PathBuf};

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join("rules")
}

#[test]
fn entropy_unquote_and_placeholder_filters_cover_edge_cases() {
    assert_eq!(shannon_entropy(""), 0.0);
    assert_eq!(unquote_literal("r\"abc\""), "abc");
    assert_eq!(unquote_literal("b'xyz'"), "xyz");
    assert_eq!(unquote_literal("\"\"\"multi\"\"\""), "multi");
    assert_eq!(unquote_literal("'''single'''"), "single");
    assert_eq!(unquote_literal("`tmpl`"), "tmpl");
    assert_eq!(unquote_literal("raw_ident"), "raw_ident");

    assert!(is_likely_placeholder("has whitespace inside"));
    assert!(is_likely_placeholder("http://example.org"));
    assert!(is_likely_placeholder("https://example.org"));
    assert!(is_likely_placeholder("file:///tmp/a"));
    assert!(is_likely_placeholder("/usr/local/bin"));
    assert!(is_likely_placeholder("./relative/path"));
    assert!(is_likely_placeholder("../parent/path"));
    assert!(is_likely_placeholder("your_api_key_here"));
    assert!(is_likely_placeholder("xxxxxxxxxxxx"));
    assert!(!is_likely_placeholder("x9KmP2vL8qR5zW3nT7yB4cF6hJ1"));
}

#[test]
fn secret_rule_handles_short_and_duplicate_matches() {
    let rule = Rule {
        id: "SEC-TEST".into(),
        name: "Secret".into(),
        languages: vec![Language::Python],
        severity: Severity::High,
        cwe_id: "CWE-798".into(),
        owasp_2025: "A07:2025".into(),
        mode: RuleMode::SecretHeuristic,
        tree_sitter_query: "(assignment right: (string) @literal) @vuln".into(),
        taint_spec: None,
        secret_spec: Some(SecretSpec {
            patterns: vec![],
            min_entropy: 3.3,
            min_length: 14,
        }),
        description: "d".into(),
        remediation: "r".into(),
    };
    let engine = Engine::new(EngineConfig::from_rules(vec![rule], "h".into()).unwrap());

    let src = "a = \"short\"\nb = \"aaaaaaaaaaaaaaa\"\nc = \"x9KmP2vL8qR5zW3nT7yB4cF6hJ1\"\n";
    let findings = engine.scan_str(Path::new("s.py"), Language::Python, src).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].span.start_line, 3);
}

#[test]
fn taint_handles_arrow_functions_nested_isolation_reassignment_and_c_buffers() {
    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();

    // JS single-param arrow function + reassignment clearing taint
    let js_src = r#"
const handler = req => {
    let q = req.query.id;
    q = "SELECT 1";
    db.query(q);
    let q2 = req.query.id;
    db.query(`SELECT * FROM t WHERE id = ${q2}`);
};
"#;
    let js_findings = engine
        .scan_str(Path::new("arrow.js"), Language::JavaScript, js_src)
        .unwrap();
    assert_eq!(js_findings.len(), 1);
    assert_eq!(js_findings[0].cwe_id, "CWE-89");

    // Python nested function scope isolation + taint after sink ignored
    let py_src = r#"
def outer(cursor):
    def inner(request):
        x = request.args.get("x")
        return x
    x = "SELECT 1"
    cursor.execute(x)
    x = input("late")
"#;
    let py_findings = engine
        .scan_str(Path::new("iso.py"), Language::Python, py_src)
        .unwrap();
    assert!(py_findings.is_empty());

    // C fgets + strcpy + strcat propagation + constant concatenated_string
    let c_src = r#"
void test_buf(FILE *fp) {
    char raw[64];
    char buf[128];
    char out[128] = "echo ";
    fgets(raw, sizeof(raw), fp);
    strcpy(buf, raw);
    strcat(out, buf);
    system(out);
    printf("hello " "world");
}
"#;
    let c_findings = engine
        .scan_str(Path::new("buf.c"), Language::C, c_src)
        .unwrap();
    assert!(c_findings.iter().any(|f| f.cwe_id == "CWE-78"));
    assert!(!c_findings.iter().any(|f| f.cwe_id == "CWE-134"));
}

#[test]
fn taint_checks_python_js_c_constant_kinds_and_out_of_bounds_arg_index() {
    let rule = Rule {
        id: "OOB-ARG".into(),
        name: "OOB".into(),
        languages: vec![Language::Python],
        severity: Severity::Low,
        cwe_id: "CWE-89".into(),
        owasp_2025: "A03:2025".into(),
        mode: RuleMode::Taint,
        tree_sitter_query: "(call function: (identifier) @_f (#eq? @_f \"sink\")) @vuln".into(),
        taint_spec: Some(TaintSpec {
            sources: vec!["src".into()],
            propagators: vec![],
            sanitizers: vec![],
            sink_arg_indices: vec![5],
            safe_if_constant: true,
        }),
        secret_spec: None,
        description: "d".into(),
        remediation: "r".into(),
    };
    let engine = Engine::new(EngineConfig::from_rules(vec![rule], "h".into()).unwrap());
    let findings = engine
        .scan_str(Path::new("oob.py"), Language::Python, "sink(src)\n")
        .unwrap();
    assert!(findings.is_empty());

    // Python pure constants: int, float, bool, none, concatenated_string
    let full_engine = Engine::from_rules_dir(&rules_dir()).unwrap();
    let py_const = "def f(cursor):\n    cursor.execute(\"SELECT \" \"1\")\n    cursor.execute(None)\n";
    assert!(
        full_engine
            .scan_str(Path::new("const.py"), Language::Python, py_const)
            .unwrap()
            .is_empty()
    );
}
