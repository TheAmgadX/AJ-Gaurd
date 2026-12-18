use aj_gaurd_engine::{EvalReport, Finding, ScanReport, Severity};
use owo_colors::OwoColorize;

pub fn print_terminal_report(report: &ScanReport) {
    println!("{}", "AJ-Gaurd Security Scan Report".bold().cyan());
    println!(
        "Target: {} | Files: {} | Duration: {} ms",
        report.target, report.files_scanned, report.duration_ms
    );
    println!(
        "Summary: {} critical, {} high, {} medium, {} low ({} suppressed)\n",
        report.summary_counts.critical.red().bold(),
        report.summary_counts.high.bright_red().bold(),
        report.summary_counts.medium.yellow().bold(),
        report.summary_counts.low.blue().bold(),
        report.summary_counts.suppressed.dimmed(),
    );

    if report.findings.is_empty() {
        println!("{}", "No vulnerabilities detected.".green().bold());
        return;
    }

    for (idx, finding) in report.findings.iter().enumerate() {
        print_finding(idx + 1, finding);
    }
}

fn print_finding(index: usize, f: &Finding) {
    let sev_label = match f.severity {
        Severity::Critical => format!("[{}]", f.severity).red().bold().to_string(),
        Severity::High => format!("[{}]", f.severity).bright_red().bold().to_string(),
        Severity::Medium => format!("[{}]", f.severity).yellow().bold().to_string(),
        Severity::Low => format!("[{}]", f.severity).blue().bold().to_string(),
    };
    let suppressed_tag = if f.suppressed {
        format!(" {}", "(SUPPRESSED)".dimmed())
    } else {
        String::new()
    };

    println!(
        "{}. {} {} ({} | {}) — {}{}",
        index,
        sev_label,
        f.rule_id.bold(),
        f.cwe_id.cyan(),
        f.owasp_2025.dimmed(),
        f.title.bold(),
        suppressed_tag,
    );
    println!(
        "   {} {}:{}:{}",
        "at".dimmed(),
        f.file_path,
        f.span.start_line,
        f.span.start_col
    );

    for (offset, line) in f.snippet.lines().enumerate() {
        println!(
            "   {:>4} | {}",
            (f.span.start_line + offset).dimmed(),
            line
        );
    }

    if !f.taint_trace.is_empty() {
        println!("   {}", "Taint Path:".yellow().bold());
        for step in &f.taint_trace {
            println!(
                "     -> {}:{} `{}` ({})",
                step.file_path, step.line, step.symbol, step.note
            );
        }
    }

    println!("   {} {}", "Risk:".bold(), f.message.trim());
    println!("   {} {}\n", "Suggestion:".green().bold(), f.remediation.trim());
}

pub fn print_eval_report(eval: &EvalReport) {
    println!("{}", "AJ-Gaurd Evaluation Report".bold().cyan());
    println!(
        "Vulnerable files: {} | Patched files: {}",
        eval.vulnerable_files, eval.patched_files
    );
    println!(
        "Expectations matched: {}/{} | Recall: {:.1}% | Precision: {:.1}%",
        eval.expectations_matched, eval.expectations_total, eval.recall_pct, eval.precision_pct
    );

    if !eval.missed_expectations.is_empty() {
        println!("\n{}", "Missed Expectations:".red().bold());
        for m in &eval.missed_expectations {
            println!("  - {}:{} expected {}", m.file_path, m.line, m.cwe_id);
        }
    }

    if !eval.false_positives.is_empty() {
        println!("\n{}", "False Positives on Patched Samples:".red().bold());
        for fp in &eval.false_positives {
            println!(
                "  - {}:{} {} ({})",
                fp.file_path, fp.span.start_line, fp.rule_id, fp.cwe_id
            );
        }
    }

    if eval.passed() {
        println!("\n{}", "EVALUATION GATE PASSED (100% recall, 0 false positives)".green().bold());
    } else {
        println!("\n{}", "EVALUATION GATE FAILED".red().bold());
    }
}
