use aj_gaurd_engine::{Finding, ScanReport, Severity};
use serde_json::{Value, json};

/// Render a `ScanReport` as SARIF 2.1.0 JSON for CI/CD and code-scanning tools.
pub fn to_sarif_json(report: &ScanReport) -> Result<String, serde_json::Error> {
    let results: Vec<Value> = report.findings.iter().map(finding_to_sarif).collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "AJ-Gaurd",
                    "version": report.tool_version,
                    "informationUri": "https://github.com/TheAmgadX/AJ-Gaurd"
                }
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&sarif)
}

fn finding_to_sarif(f: &Finding) -> Value {
    let level = match f.severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    };

    json!({
        "ruleId": f.rule_id,
        "level": level,
        "message": {
            "text": format!("{} ({} | {}): {}", f.title, f.cwe_id, f.owasp_2025, f.message.trim())
        },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": { "uri": f.file_path },
                "region": {
                    "startLine": f.span.start_line,
                    "startColumn": f.span.start_col,
                    "endLine": f.span.end_line,
                    "endColumn": f.span.end_col
                }
            }
        }],
        "properties": {
            "cwe": f.cwe_id,
            "owasp2025": f.owasp_2025,
            "severity": f.severity.as_str(),
            "suppressed": f.suppressed
        }
    })
}
