use aj_gaurd_engine::{Engine, Finding, ScanReport, Severity};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use owo_colors::OwoColorize;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "aj-gaurd-cli",
    version,
    about = "AJ-Gaurd — Multi-language Static Application Security Testing (SAST) CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan a file or workspace directory for security vulnerabilities.
    Scan {
        /// Target file or directory to scan.
        target: PathBuf,

        /// Directory containing YAML vulnerability rules.
        #[arg(long, default_value = "rules")]
        rules: PathBuf,

        /// Output format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,

        /// Include findings suppressed via `aj-gaurd-ignore` comments.
        #[arg(long)]
        include_suppressed: bool,

        /// Exit with non-zero status if active vulnerabilities are found.
        #[arg(long)]
        fail_on_findings: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Terminal,
    Json,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{} {err:#}", "error:".red().bold());
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            target,
            rules,
            format,
            include_suppressed,
            fail_on_findings,
        } => {
            let engine = Engine::from_rules_dir(&rules)
                .with_context(|| format!("loading rules from {}", rules.display()))?;
            let report = engine
                .scan_path(&target, include_suppressed)
                .with_context(|| format!("scanning {}", target.display()))?;

            match format {
                OutputFormat::Terminal => print_terminal_report(&report),
                OutputFormat::Json => {
                    let json = serde_json::to_string_pretty(&report)?;
                    println!("{json}");
                }
            }

            if fail_on_findings && report.summary_counts.active_total() > 0 {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
    }
}

fn print_terminal_report(report: &ScanReport) {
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
