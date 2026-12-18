use aj_gaurd_engine::ScanReport;
use std::fmt::Write;

/// Render a `ScanReport` as a GitHub-flavored Markdown audit report.
pub fn to_markdown(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# AJ-Gaurd Security Audit Report\n");
    let _ = writeln!(out, "- **Target:** `{}`", report.target);
    let _ = writeln!(out, "- **Scanned At:** {}", report.scanned_at);
    let _ = writeln!(out, "- **Files Scanned:** {}", report.files_scanned);
    let _ = writeln!(out, "- **Duration:** {} ms", report.duration_ms);
    let _ = writeln!(
        out,
        "- **Summary:** {} Critical, {} High, {} Medium, {} Low ({} suppressed)\n",
        report.summary_counts.critical,
        report.summary_counts.high,
        report.summary_counts.medium,
        report.summary_counts.low,
        report.summary_counts.suppressed,
    );

    if report.findings.is_empty() {
        let _ = writeln!(out, "No active vulnerabilities detected.");
        return out;
    }

    let _ = writeln!(out, "## Findings\n");
    for (idx, f) in report.findings.iter().enumerate() {
        let _ = writeln!(
            out,
            "### {}. [{}] {} (`{}` | {})\n",
            idx + 1,
            f.severity,
            f.title,
            f.rule_id,
            f.cwe_id
        );
        let _ = writeln!(out, "- **OWASP 2025:** {}", f.owasp_2025);
        let _ = writeln!(
            out,
            "- **Location:** `{}:{}:{}`",
            f.file_path, f.span.start_line, f.span.start_col
        );
        let _ = writeln!(out, "\n```text\n{}\n```\n", f.snippet);
        if !f.taint_trace.is_empty() {
            let _ = writeln!(out, "**Taint Path:**");
            for step in &f.taint_trace {
                let _ = writeln!(
                    out,
                    "- `{}:{}` `{}` — {}",
                    step.file_path, step.line, step.symbol, step.note
                );
            }
            out.push('\n');
        }
        let _ = writeln!(out, "**Risk:** {}\n", f.message.trim());
        let _ = writeln!(out, "**Remediation:**\n{}\n", f.remediation.trim());
    }

    out
}
