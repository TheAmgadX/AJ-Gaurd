use aj_gaurd_engine::ScanReport;
use std::fmt::Write;

/// Render a self-contained HTML security audit report.
pub fn to_html(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>AJ-Gaurd Security Report</title>\
<style>body{{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#111}}\
.card{{border:1px solid #ddd;border-radius:8px;padding:1rem;margin:1rem 0}}\
.sev{{font-weight:700;padding:2px 8px;border-radius:4px;background:#fee2e2;color:#991b1b}}\
pre{{background:#f8fafc;padding:.75rem;border-radius:6px;overflow-x:auto}}</style></head><body>"
    );
    let _ = writeln!(out, "<h1>AJ-Gaurd Security Audit Report</h1>");
    let _ = writeln!(
        out,
        "<p><strong>Target:</strong> {} | <strong>Files:</strong> {} | <strong>Duration:</strong> {} ms</p>",
        escape_html(&report.target),
        report.files_scanned,
        report.duration_ms
    );
    let _ = writeln!(
        out,
        "<p><strong>Summary:</strong> {} Critical, {} High, {} Medium, {} Low ({} suppressed)</p>",
        report.summary_counts.critical,
        report.summary_counts.high,
        report.summary_counts.medium,
        report.summary_counts.low,
        report.summary_counts.suppressed
    );

    for f in &report.findings {
        let _ = writeln!(out, "<div class=\"card\">");
        let _ = writeln!(
            out,
            "<span class=\"sev\">{}</span> <strong>{}</strong> ({} | {})",
            escape_html(f.severity.as_str()),
            escape_html(&f.title),
            escape_html(&f.rule_id),
            escape_html(&f.cwe_id)
        );
        let _ = writeln!(
            out,
            "<p><code>{}:{}:{}</code></p>",
            escape_html(&f.file_path),
            f.span.start_line,
            f.span.start_col
        );
        let _ = writeln!(out, "<pre>{}</pre>", escape_html(&f.snippet));
        let _ = writeln!(out, "<p>{}</p>", escape_html(f.message.trim()));
        let _ = writeln!(out, "</div>");
    }

    let _ = writeln!(out, "</body></html>");
    out
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
