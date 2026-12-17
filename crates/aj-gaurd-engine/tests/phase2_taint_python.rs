use aj_gaurd_engine::{Engine, Language};
use std::path::{Path, PathBuf};

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("rules")
}

#[test]
fn python_sqli_detects_fstring_and_ignores_parameterized_query() {
    let engine = Engine::from_rules_dir(&rules_dir()).expect("rules compile");

    let vuln = r#"
def get_user(request, cursor):
    uid = request.args.get("id")
    query = f"SELECT * FROM users WHERE id = {uid}"
    cursor.execute(query)
"#;
    let findings = engine
        .scan_str(Path::new("routes.py"), Language::Python, vuln)
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].cwe_id, "CWE-89");
    assert_eq!(findings[0].taint_trace.len(), 2);

    let safe = r#"
def get_user(request, cursor):
    uid = request.args.get("id")
    cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))
"#;
    let safe_findings = engine
        .scan_str(Path::new("routes.py"), Language::Python, safe)
        .unwrap();
    assert!(safe_findings.is_empty(), "parameterized query must be safe");
}

#[test]
fn python_cmdi_xss_and_path_traversal_respect_sanitizers() {
    let engine = Engine::from_rules_dir(&rules_dir()).unwrap();

    let vuln = r#"
import os
from markupsafe import Markup

def handler(request):
    cmd = request.args.get("host")
    os.system("ping -c 1 " + cmd)
    name = request.form.get("name")
    html = Markup("<b>" + name + "</b>")
    fname = request.args.get("file")
    return open("/var/data/" + fname), html
"#;
    let findings = engine
        .scan_str(Path::new("views.py"), Language::Python, vuln)
        .unwrap();
    let cwes: Vec<&str> = findings.iter().map(|f| f.cwe_id.as_str()).collect();
    assert!(cwes.contains(&"CWE-78"));
    assert!(cwes.contains(&"CWE-79"));
    assert!(cwes.contains(&"CWE-22"));

    let safe = r#"
import os, shlex, html
from markupsafe import Markup

def handler(request):
    cmd = shlex.quote(request.args.get("host"))
    os.system("ping -c 1 " + cmd)
    name = html.escape(request.form.get("name"))
    rendered = Markup("<b>" + name + "</b>")
    fname = os.path.basename(request.args.get("file"))
    return open(os.path.join("/var/data", fname)), rendered
"#;
    let safe_findings = engine
        .scan_str(Path::new("views.py"), Language::Python, safe)
        .unwrap();
    assert!(
        safe_findings.is_empty(),
        "sanitized calls should produce 0 findings, got: {safe_findings:#?}"
    );
}
