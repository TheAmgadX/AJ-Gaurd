use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_aj-gaurd-cli")
}

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join("rules")
}

fn samples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join("samples")
}

#[test]
fn cli_scan_formats_exit_codes_and_eval_work_end_to_end() {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let tmp = std::env::temp_dir().join(format!("aj_gaurd_cli_test_{nonce}"));
    fs::create_dir_all(&tmp).unwrap();

    let vuln_file = tmp.join("vuln.py");
    let clean_file = tmp.join("clean.py");
    fs::write(&vuln_file, "def f(request, cursor):\n    cursor.execute(f\"SELECT {request.args.get('id')}\")\n").unwrap();
    fs::write(&clean_file, "def ok():\n    return 1\n").unwrap();

    // Terminal output + --fail-on-findings returns exit code 1 on vulnerable file
    let out_vuln = Command::new(bin_path())
        .args(["scan", vuln_file.to_str().unwrap(), "--rules", rules_dir().to_str().unwrap(), "--fail-on-findings", "--no-cache"])
        .output()
        .unwrap();
    assert_eq!(out_vuln.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out_vuln.stdout);
    assert!(stdout.contains("Taint Path:"));

    // Clean file returns exit code 0
    let out_clean = Command::new(bin_path())
        .args(["scan", clean_file.to_str().unwrap(), "--rules", rules_dir().to_str().unwrap(), "--fail-on-findings"])
        .output()
        .unwrap();
    assert_eq!(out_clean.status.code(), Some(0));

    // Markdown, SARIF, HTML, JSON + --output file
    for (fmt, marker) in [
        ("json", "\"findings\""),
        ("markdown", "# AJ-Gaurd Security Audit Report"),
        ("sarif", "\"2.1.0\""),
        ("html", "<!DOCTYPE html>"),
    ] {
        let out_file = tmp.join(format!("report.{fmt}"));
        let status = Command::new(bin_path())
            .args([
                "scan",
                vuln_file.to_str().unwrap(),
                "--rules",
                rules_dir().to_str().unwrap(),
                "--format",
                fmt,
                "--output",
                out_file.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let content = fs::read_to_string(&out_file).unwrap();
        assert!(content.contains(marker));
    }

    // Nonexistent target returns exit code 2
    let err_out = Command::new(bin_path())
        .args(["scan", "/does/not/exist/xyz.py", "--rules", rules_dir().to_str().unwrap()])
        .status()
        .unwrap();
    assert_eq!(err_out.code(), Some(2));

    // `eval samples` passes with exit code 0 in both terminal & json formats
    let eval_term = Command::new(bin_path())
        .args(["eval", samples_dir().to_str().unwrap(), "--rules", rules_dir().to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(eval_term.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&eval_term.stdout).contains("EVALUATION GATE PASSED"));

    let eval_json = Command::new(bin_path())
        .args(["eval", samples_dir().to_str().unwrap(), "--rules", rules_dir().to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(eval_json.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&eval_json.stdout).contains("\"recall_pct\": 100.0"));

    fs::remove_dir_all(&tmp).ok();
}
