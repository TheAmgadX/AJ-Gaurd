use aj_gaurd_engine::secrets::entropy::shannon_entropy;
use aj_gaurd_engine::{Engine, Language};
use std::path::{Path, PathBuf};

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("rules")
}

#[test]
fn secret_scanner_uses_regex_and_shannon_entropy_without_placeholder_fps() {
    assert!(shannon_entropy("aaaaaaa") < 0.1);
    assert!(shannon_entropy("x9K#mP2$vL8@qR5!zW3^nT7&") > 4.0);

    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();

    let py_src = r#"
aws_key = "AKIAIOSFODNN7EXAMPLE"
token = "x9KmP2vL8qR5zW3nT7yB4cF6hJ1"
api_key = "changeme"
endpoint_key = "https://api.example.com/v1/auth"
"#;
    let py_findings = engine
        .scan_str(Path::new("cfg.py"), Language::Python, py_src)
        .unwrap();
    assert_eq!(py_findings.len(), 2);
    assert!(py_findings.iter().all(|f| f.cwe_id == "CWE-798"));

    let js_secret = format!("ghp_{}", "1234567890abcdefghij1234567890abcd");
    let js_src = format!(
        "const secretToken = \"{js_secret}\";\nconst password = \"changeme\";\n"
    );
    let js_findings = engine
        .scan_str(Path::new("cfg.js"), Language::JavaScript, &js_src)
        .unwrap();
    assert_eq!(js_findings.len(), 1);
    assert_eq!(js_findings[0].cwe_id, "CWE-798");

    let c_secret = format!("sk_live_{}", "51N9xYzAbCdEfGhIjKlMnOpQr");
    let c_src = format!(
        "const char *api_key = \"{c_secret}\";\nconst char *dummy_key = \"placeholder\";\n"
    );
    let c_findings = engine
        .scan_str(Path::new("cfg.c"), Language::C, &c_src)
        .unwrap();
    assert_eq!(c_findings.len(), 1);
    assert_eq!(c_findings[0].cwe_id, "CWE-798");
}

#[test]
fn non_injection_rules_cover_crypto_tls_deserialization_debug_and_input() {
    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();

    let py_src = r#"
import hashlib, pickle, random
DEBUG = True
h = hashlib.md5(b"abc")
r = random.randint(1, 10)
obj = pickle.loads(raw)
"#;
    let py_cwes: Vec<String> = engine
        .scan_str(Path::new("misc.py"), Language::Python, py_src)
        .unwrap()
        .into_iter()
        .map(|f| f.cwe_id)
        .collect();
    assert!(py_cwes.contains(&"CWE-489".to_string()));
    assert!(py_cwes.contains(&"CWE-328".to_string()));
    assert!(py_cwes.contains(&"CWE-327".to_string()));
    assert!(py_cwes.contains(&"CWE-502".to_string()));

    let js_src = r#"
const h = crypto.createHash("md5");
const n = Math.random();
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
app.use(cors({ origin: "*" }));
"#;
    let js_cwes: Vec<String> = engine
        .scan_str(Path::new("misc.js"), Language::JavaScript, js_src)
        .unwrap()
        .into_iter()
        .map(|f| f.cwe_id)
        .collect();
    assert!(js_cwes.contains(&"CWE-328".to_string()));
    assert!(js_cwes.contains(&"CWE-327".to_string()));
    assert!(js_cwes.contains(&"CWE-295".to_string()));
    assert!(js_cwes.contains(&"CWE-489".to_string()));

    let c_src = r#"
void misc(CURL *c, char *buf) {
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0L);
    MD5(buf, 4, buf);
    int r = rand();
    scanf("%s", buf);
}
"#;
    let c_cwes: Vec<String> = engine
        .scan_str(Path::new("misc.c"), Language::C, c_src)
        .unwrap()
        .into_iter()
        .map(|f| f.cwe_id)
        .collect();
    assert!(c_cwes.contains(&"CWE-295".to_string()));
    assert!(c_cwes.contains(&"CWE-328".to_string()));
    assert!(c_cwes.contains(&"CWE-327".to_string()));
    assert!(c_cwes.contains(&"CWE-20".to_string()));

    let c_safe = r#"
void misc_safe(CURL *c, char *buf) {
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
    scanf("%63s", buf);
}
"#;
    assert!(
        engine
            .scan_str(Path::new("misc_safe.c"), Language::C, c_safe)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn non_secret_keys_and_unrelated_false_or_true_literals_do_not_false_positive() {
    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();

    // JS `{ ok: false }` must NOT match JS-TLS-001, and `{ key: 'GET:/...' }` must NOT match JS-SECRET-001.
    let js_safe = r#"
const status = { ok: false, in_cluster: false, degraded: false };
const tags = { service: 'conversations', key: 'GET:/api/v1/conversations/{id}' };
"#;
    let js_findings = engine
        .scan_str(Path::new("safe_k6.js"), Language::JavaScript, js_safe)
        .unwrap();
    assert!(
        js_findings.is_empty(),
        "expected no false positives on JS safe object literals, got: {js_findings:#?}"
    );

    // Python `flag = True` must NOT match PY-DEBUG-001 (only `DEBUG = True`).
    let py_safe = "enabled = True\n";
    let py_findings = engine
        .scan_str(Path::new("safe_flag.py"), Language::Python, py_safe)
        .unwrap();
    assert!(
        py_findings.is_empty(),
        "expected no false positives on Python `enabled = True`, got: {py_findings:#?}"
    );

    // Go Redis cache key `key := "auth:test:..."` must NOT match GO-SECRET-001.
    let go_safe = "package main\nfunc f() { key := \"auth:test:hash-val-12345\"; _ = key }\n";
    let go_findings = engine
        .scan_str(Path::new("redis_key.go"), Language::Go, go_safe)
        .unwrap();
    assert!(
        go_findings.is_empty(),
        "expected no false positives on Go Redis cache key, got: {go_findings:#?}"
    );
}
