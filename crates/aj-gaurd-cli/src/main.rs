mod export;
mod format;

use aj_gaurd_engine::{Engine, evaluate_samples};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use export::{to_html, to_markdown, to_sarif_json};
use format::{print_eval_report, print_terminal_report};
use owo_colors::OwoColorize;
use std::fs;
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

        /// Directory containing YAML vulnerability rules (defaults to `./rules` or built-in rules).
        #[arg(long)]
        rules: Option<PathBuf>,

        /// Output format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,

        /// Write formatted output to a file instead of stdout.
        #[arg(long, short)]
        output: Option<PathBuf>,

        /// Bypass reading/writing the `.aj-gaurd/` persistent cache.
        #[arg(long)]
        no_cache: bool,

        /// Include findings suppressed via `aj-gaurd-ignore` comments.
        #[arg(long)]
        include_suppressed: bool,

        /// Exit with non-zero status if active vulnerabilities are found.
        #[arg(long)]
        fail_on_findings: bool,
    },

    /// Evaluate accuracy against paired `samples/vulnerable/` and `samples/patched/` fixtures.
    Eval {
        /// Root samples directory containing `vulnerable/` and `patched/`.
        #[arg(default_value = "samples")]
        samples: PathBuf,

        /// Directory containing YAML vulnerability rules (defaults to `./rules` or built-in rules).
        #[arg(long)]
        rules: Option<PathBuf>,

        /// Output format.
        #[arg(long, value_enum, default_value_t = EvalFormat::Terminal)]
        format: EvalFormat,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Terminal,
    Json,
    Markdown,
    Sarif,
    Html,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EvalFormat {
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
            output,
            no_cache,
            include_suppressed,
            fail_on_findings,
        } => {
            let engine = load_engine(rules.as_deref())?;
            let (report, _) = engine
                .scan_path_with_options(&target, include_suppressed, !no_cache)
                .with_context(|| format!("scanning {}", target.display()))?;

            let rendered = match format {
                OutputFormat::Terminal => None,
                OutputFormat::Json => Some(serde_json::to_string_pretty(&report)?),
                OutputFormat::Markdown => Some(to_markdown(&report)),
                OutputFormat::Sarif => Some(to_sarif_json(&report)?),
                OutputFormat::Html => Some(to_html(&report)),
            };

            if let Some(text) = rendered {
                if let Some(path) = output {
                    fs::write(&path, text)
                        .with_context(|| format!("writing report to {}", path.display()))?;
                } else {
                    println!("{text}");
                }
            } else {
                print_terminal_report(&report);
            }

            if fail_on_findings && report.summary_counts.active_total() > 0 {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Commands::Eval {
            samples,
            rules,
            format,
        } => {
            let engine = load_engine(rules.as_deref())?;
            let eval = evaluate_samples(&engine, &samples)
                .with_context(|| format!("evaluating samples in {}", samples.display()))?;

            match format {
                EvalFormat::Terminal => print_eval_report(&eval),
                EvalFormat::Json => println!("{}", serde_json::to_string_pretty(&eval)?),
            }

            if eval.passed() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
    }
}

fn load_engine(rules_dir: Option<&std::path::Path>) -> Result<Engine> {
    if let Some(dir) = rules_dir {
        return Engine::from_rules_dir(dir)
            .with_context(|| format!("loading rules from {}", dir.display()));
    }
    let default_dir = std::path::Path::new("rules");
    if default_dir.is_dir() {
        return Engine::from_rules_dir(default_dir)
            .with_context(|| format!("loading rules from {}", default_dir.display()));
    }
    Engine::from_builtin().context("loading built-in rules")
}
