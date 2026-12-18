use crate::error::EngineError;
use crate::eval::markers::{Expectation, parse_expectations};
use crate::model::{Finding, Language};
use crate::scanner::Engine;
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Evaluation metrics comparing `samples/vulnerable/` and `samples/patched/`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalReport {
    pub vulnerable_files: usize,
    pub patched_files: usize,
    pub expectations_total: usize,
    pub expectations_matched: usize,
    pub recall_pct: f64,
    pub precision_pct: f64,
    pub missed_expectations: Vec<Expectation>,
    pub false_positives: Vec<Finding>,
}

impl EvalReport {
    pub fn passed(&self) -> bool {
        self.expectations_total > 0
            && self.missed_expectations.is_empty()
            && self.false_positives.is_empty()
    }
}

/// Run the evaluation harness against `<samples_dir>/vulnerable` and `<samples_dir>/patched`.
pub fn evaluate_samples(engine: &Engine, samples_dir: &Path) -> Result<EvalReport, EngineError> {
    let vuln_dir = samples_dir.join("vulnerable");
    let patched_dir = samples_dir.join("patched");

    let expectations = collect_dir_expectations(&vuln_dir)?;
    let (vuln_report, _) = engine.scan_path_with_options(&vuln_dir, false, false)?;
    let (patched_report, _) = engine.scan_path_with_options(&patched_dir, false, false)?;

    let mut missed = Vec::new();
    let mut matched = 0;

    for exp in &expectations {
        let hit = vuln_report.findings.iter().any(|f| {
            f.file_path == exp.file_path
                && f.span.start_line <= exp.line
                && exp.line <= f.span.end_line
                && f.cwe_id.eq_ignore_ascii_case(&exp.cwe_id)
        });
        if hit {
            matched += 1;
        } else {
            missed.push(exp.clone());
        }
    }

    let total = expectations.len();
    let recall_pct = if total == 0 {
        0.0
    } else {
        (matched as f64 / total as f64) * 100.0
    };

    let fp_count = patched_report.findings.len();
    let precision_pct = if matched + fp_count == 0 {
        100.0
    } else {
        (matched as f64 / (matched + fp_count) as f64) * 100.0
    };

    Ok(EvalReport {
        vulnerable_files: vuln_report.files_scanned,
        patched_files: patched_report.files_scanned,
        expectations_total: total,
        expectations_matched: matched,
        recall_pct,
        precision_pct,
        missed_expectations: missed,
        false_positives: patched_report.findings,
    })
}

fn collect_dir_expectations(dir: &Path) -> Result<Vec<Expectation>, EngineError> {
    if !dir.exists() {
        return Err(EngineError::Io {
            path: dir.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "evaluation directory does not exist",
            ),
        });
    }

    let mut out = Vec::new();
    let walker = WalkBuilder::new(dir)
        .filter_entry(|entry| entry.file_name() != ".aj-gaurd")
        .build();

    let mut paths = Vec::new();
    for entry in walker.flatten() {
        let path = entry.path();
        if path.is_file() && Language::from_path(path).is_some() {
            paths.push(path.to_path_buf());
        }
    }
    paths.sort();

    for path in paths {
        let content = fs::read_to_string(&path).map_err(|source| EngineError::Io {
            path: path.clone(),
            source,
        })?;
        out.extend(parse_expectations(&path, &content));
    }

    Ok(out)
}
