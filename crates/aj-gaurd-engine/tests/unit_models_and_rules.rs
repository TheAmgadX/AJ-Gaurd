use aj_gaurd_engine::model::{
    Language, NoOpTriageHook, Rule, RuleMode, SecretSpec, Severity, SeverityCounts, TaintSpec,
    TriageHook, TriageRequest, TriageResult, TriageVerdict,
};
use aj_gaurd_engine::span::{extract_snippet, is_suppressed};
use aj_gaurd_engine::{Engine, EngineConfig, EngineError};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn language_and_severity_helpers_cover_all_variants() {
    assert_eq!(Language::from_path(Path::new("a.py")), Some(Language::Python));
    assert_eq!(Language::from_path(Path::new("a.PYW")), Some(Language::Python));
    assert_eq!(Language::from_path(Path::new("a.js")), Some(Language::JavaScript));
    assert_eq!(Language::from_path(Path::new("a.jsx")), Some(Language::JavaScript));
    assert_eq!(Language::from_path(Path::new("a.mjs")), Some(Language::JavaScript));
    assert_eq!(Language::from_path(Path::new("a.cjs")), Some(Language::JavaScript));
    assert_eq!(Language::from_path(Path::new("a.c")), Some(Language::C));
    assert_eq!(Language::from_path(Path::new("a.h")), Some(Language::C));
    assert_eq!(Language::from_path(Path::new("main.go")), Some(Language::Go));
    assert_eq!(Language::from_path(Path::new("a.rs")), None);
    assert_eq!(Language::from_path(Path::new("Makefile")), None);

    assert_eq!(Language::Python.to_string(), "python");
    assert_eq!(Language::JavaScript.to_string(), "javascript");
    assert_eq!(Language::C.to_string(), "c");
    assert_eq!(Language::Go.to_string(), "go");

    assert!(Severity::Critical < Severity::High);
    assert!(Severity::High < Severity::Medium);
    assert!(Severity::Medium < Severity::Low);
    assert_eq!(Severity::Critical.to_string(), "Critical");
    assert_eq!(Severity::High.to_string(), "High");
    assert_eq!(Severity::Medium.to_string(), "Medium");
    assert_eq!(Severity::Low.to_string(), "Low");

    let mut counts = SeverityCounts::default();
    counts.record(Severity::Critical, false);
    counts.record(Severity::High, false);
    counts.record(Severity::Medium, false);
    counts.record(Severity::Low, false);
    counts.record(Severity::Critical, true);
    assert_eq!(counts.active_total(), 4);
    assert_eq!(counts.suppressed, 1);
}

#[test]
fn noop_triage_hook_and_error_display() {
    let engine = Engine::new(EngineConfig::from_rules(vec![], "h".into()).unwrap());
    let f = aj_gaurd_engine::Finding {
        rule_id: "R1".into(),
        title: "T".into(),
        severity: Severity::Low,
        cwe_id: "CWE-1".into(),
        owasp_2025: "A01:2025".into(),
        language: Language::Python,
        file_path: "a.py".into(),
        span: aj_gaurd_engine::TextSpan {
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            start_col: 1,
            end_line: 1,
            end_col: 2,
        },
        snippet: "x".into(),
        taint_trace: vec![],
        message: "m".into(),
        remediation: "r".into(),
        suppressed: false,
        triage: Some(TriageResult {
            verdict: TriageVerdict::Confirmed,
            confidence: 0.9,
            reasoning: "ok".into(),
            suggested_patch: None,
        }),
    };
    let hook = NoOpTriageHook;
    let req = TriageRequest {
        finding: f,
        context_snippet: "x".into(),
    };
    assert!(hook.triage(&req).unwrap().is_none());
    assert_eq!(engine.config().rules_for(Language::C).len(), 0);
}

#[test]
fn rule_validation_and_error_paths() {
    let base_rule = Rule {
        id: "TEST-1".into(),
        name: "Test".into(),
        languages: vec![Language::Python],
        severity: Severity::Low,
        cwe_id: "CWE-20".into(),
        owasp_2025: "A01:2025".into(),
        mode: RuleMode::QueryOnly,
        tree_sitter_query: "(identifier) @vuln".into(),
        taint_spec: None,
        secret_spec: None,
        description: "desc".into(),
        remediation: "rem".into(),
    };

    // Empty ID
    let mut r = base_rule.clone();
    r.id = "  ".into();
    assert!(matches!(
        EngineConfig::from_rules(vec![r], "h".into()),
        Err(EngineError::InvalidRule { .. })
    ));

    // Empty languages
    let mut r = base_rule.clone();
    r.languages.clear();
    assert!(matches!(
        EngineConfig::from_rules(vec![r], "h".into()),
        Err(EngineError::InvalidRule { .. })
    ));

    // Taint without taint_spec
    let mut r = base_rule.clone();
    r.mode = RuleMode::Taint;
    assert!(matches!(
        EngineConfig::from_rules(vec![r], "h".into()),
        Err(EngineError::InvalidRule { .. })
    ));

    // SecretHeuristic without secret_spec
    let mut r = base_rule.clone();
    r.mode = RuleMode::SecretHeuristic;
    assert!(matches!(
        EngineConfig::from_rules(vec![r], "h".into()),
        Err(EngineError::InvalidRule { .. })
    ));

    // Invalid tree-sitter query
    let mut r = base_rule.clone();
    r.tree_sitter_query = "(nonexistent_node_type_xyz) @vuln".into();
    assert!(matches!(
        EngineConfig::from_rules(vec![r], "h".into()),
        Err(EngineError::QueryCompile { .. })
    ));

    // Invalid secret regex
    let mut r = base_rule.clone();
    r.mode = RuleMode::SecretHeuristic;
    r.secret_spec = Some(SecretSpec {
        patterns: vec!["[unclosed".into()],
        min_entropy: 3.0,
        min_length: 8,
    });
    assert!(matches!(
        EngineConfig::from_rules(vec![r], "h".into()),
        Err(EngineError::SecretRegexCompile { .. })
    ));

    // YAML parse error & Io error from directory
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let bad_dir = std::env::temp_dir().join(format!("aj_gaurd_bad_rules_{nonce}"));
    assert!(matches!(
        EngineConfig::load_from_dir(&bad_dir),
        Err(EngineError::Io { .. })
    ));
    fs::create_dir_all(&bad_dir).unwrap();
    fs::write(bad_dir.join("broken.yml"), "not: [valid: yaml").unwrap();
    assert!(matches!(
        EngineConfig::load_from_dir(&bad_dir),
        Err(EngineError::YamlRule { .. })
    ));
    fs::remove_dir_all(&bad_dir).ok();

    // Valid TaintSpec builds cleanly
    let mut r = base_rule;
    r.mode = RuleMode::Taint;
    r.taint_spec = Some(TaintSpec {
        sources: vec!["input(".into()],
        propagators: vec![],
        sanitizers: vec![],
        sink_arg_indices: vec![0],
        safe_if_constant: true,
    });
    assert!(EngineConfig::from_rules(vec![r], "h".into()).is_ok());

    let rules_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join("rules");
    let from_dir = Engine::from_rules_dir(&rules_dir).unwrap();
    let builtin = Engine::from_builtin().unwrap();
    assert_eq!(from_dir.config().rule_count(), builtin.config().rule_count());
    assert_eq!(from_dir.config().rules_hash, builtin.config().rules_hash);
}

#[test]
fn span_snippet_and_suppression_edge_cases() {
    assert_eq!(extract_snippet(&[], 1, 1), "");
    assert_eq!(extract_snippet(&["line1", "line2"], 0, 1), "");
    assert_eq!(extract_snippet(&["line1", "line2", "line3"], 1, 2), "line1\nline2");
    assert_eq!(extract_snippet(&["line1"], 1, 99), "line1");

    let lines = vec![
        "# aj-gaurd-ignore: cwe-89, CWE-78",
        "cursor.execute(q)",
        "x = 1 # aj-gaurd-ignore:",
    ];
    assert!(is_suppressed(&lines, 2, "CWE-89", "PY-SQLI-001"));
    assert!(is_suppressed(&lines, 2, "CWE-78", "PY-CMDI-001"));
    assert!(!is_suppressed(&lines, 2, "CWE-22", "PY-PATH-001"));
    assert!(!is_suppressed(&lines, 3, "CWE-89", "PY-SQLI-001"));
    assert!(!is_suppressed(&lines, 0, "CWE-89", "PY-SQLI-001"));
    assert!(!is_suppressed(&lines, 99, "CWE-89", "PY-SQLI-001"));
}
