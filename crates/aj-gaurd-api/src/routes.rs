use crate::archive::{ArchiveLimits, extract_zip_safely, sanitize_rel_path};
use crate::error::ApiError;
use aj_gaurd_engine::{Engine, Language, ScanReport, SeverityCounts};
use axum::extract::{Multipart, State};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use tempfile::TempDir;

/// Shared state held by all `aj-gaurd-api` HTTP handlers.
#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<Engine>,
    pub limits: ArchiveLimits,
}

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub tool_version: &'static str,
    pub languages: [&'static str; 4],
}

#[derive(Debug, Deserialize)]
pub struct ScanCodeRequest {
    pub filename: Option<String>,
    pub language: Option<Language>,
    pub code: String,
    pub include_suppressed: Option<bool>,
}

struct UploadedFile {
    filename: String,
    bytes: Vec<u8>,
}

pub async fn health_handler() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        tool_version: env!("CARGO_PKG_VERSION"),
        languages: ["python", "javascript", "c", "go"],
    })
}

/// Scan an inline source snippet via JSON (`POST /api/scan/code`).
pub async fn scan_code_handler(
    State(state): State<AppState>,
    Json(req): Json<ScanCodeRequest>,
) -> Result<Json<ScanReport>, ApiError> {
    if req.code.len() > state.limits.max_file_bytes {
        return Err(ApiError::PayloadTooLarge(format!(
            "code payload exceeds {} bytes",
            state.limits.max_file_bytes
        )));
    }
    if req.code.trim().is_empty() {
        return Err(ApiError::BadRequest("source code cannot be empty".to_string()));
    }

    let (lang, display_name) = resolve_snippet_target(req.filename.as_deref(), req.language)?;
    let include_suppressed = req.include_suppressed.unwrap_or(false);
    let engine = Arc::clone(&state.engine);
    let code = req.code;

    let report = tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let path = Path::new(&display_name);
        let all_findings = engine
            .scan_str(path, lang, &code)
            .map_err(|e| ApiError::Internal(e.to_string()))?;

        let mut summary_counts = SeverityCounts::default();
        let mut findings = Vec::new();
        for f in all_findings {
            summary_counts.record(f.severity, f.suppressed);
            if include_suppressed || !f.suppressed {
                findings.push(f);
            }
        }

        let mut files_by_language = BTreeMap::new();
        files_by_language.insert(lang, 1);

        Ok::<ScanReport, ApiError>(ScanReport {
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            scanned_at: Utc::now().to_rfc3339(),
            target: display_name,
            files_scanned: 1,
            files_by_language,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_counts,
            findings,
        })
    })
    .await
    .map_err(|e| ApiError::Internal(format!("worker join failed: {e}")))??;

    Ok(Json(report))
}

/// Scan uploaded files or `.zip` archives (`POST /api/scan/upload`).
pub async fn scan_upload_handler(
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Result<Json<ScanReport>, ApiError> {
    let mut language_override: Option<Language> = None;
    let mut include_suppressed = false;
    let mut uploads: Vec<UploadedFile> = Vec::new();
    let mut total_bytes: usize = 0;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::BadRequest(format!("invalid multipart payload: {e}")))?
    {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "language" => {
                let raw = field
                    .text()
                    .await
                    .map_err(|e| ApiError::BadRequest(format!("invalid language field: {e}")))?;
                language_override = parse_language_field(&raw)?;
            }
            "include_suppressed" => {
                let raw = field
                    .text()
                    .await
                    .map_err(|e| ApiError::BadRequest(format!("invalid flag field: {e}")))?;
                include_suppressed = raw.trim().eq_ignore_ascii_case("true");
            }
            "file" | "files" => {
                let filename = field
                    .file_name()
                    .map(str::to_string)
                    .unwrap_or_else(|| "upload".to_string());
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| ApiError::BadRequest(format!("failed reading upload: {e}")))?;
                total_bytes = total_bytes
                    .checked_add(bytes.len())
                    .ok_or_else(|| ApiError::PayloadTooLarge("upload size overflow".to_string()))?;
                if total_bytes > state.limits.max_upload_bytes {
                    return Err(ApiError::PayloadTooLarge(format!(
                        "total upload exceeds {} byte limit",
                        state.limits.max_upload_bytes
                    )));
                }
                uploads.push(UploadedFile {
                    filename,
                    bytes: bytes.to_vec(),
                });
            }
            _ => {}
        }
    }

    if uploads.is_empty() {
        return Err(ApiError::BadRequest(
            "no file or archive uploaded in `file` field".to_string(),
        ));
    }

    let engine = Arc::clone(&state.engine);
    let limits = state.limits;
    let report = tokio::task::spawn_blocking(move || {
        run_uploaded_scan(&engine, &uploads, language_override, include_suppressed, limits)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("worker join failed: {e}")))??;

    Ok(Json(report))
}

fn run_uploaded_scan(
    engine: &Engine,
    uploads: &[UploadedFile],
    language_override: Option<Language>,
    include_suppressed: bool,
    limits: ArchiveLimits,
) -> Result<ScanReport, ApiError> {
    let temp_dir = TempDir::new()
        .map_err(|e| ApiError::Internal(format!("failed to create temp workspace: {e}")))?;
    let root = temp_dir.path();
    let canonical_root = fs::canonicalize(root)
        .map_err(|e| ApiError::Internal(format!("failed to canonicalize temp dir: {e}")))?;

    let mut target_label = String::from("uploaded-files");
    for (idx, item) in uploads.iter().enumerate() {
        let lower_name = item.filename.to_ascii_lowercase();
        if lower_name.ends_with(".zip") {
            extract_zip_safely(&item.bytes, &canonical_root, limits)?;
            if uploads.len() == 1 {
                target_label = item.filename.clone();
            }
            continue;
        }

        if item.bytes.len() > limits.max_file_bytes {
            return Err(ApiError::PayloadTooLarge(format!(
                "file '{}' exceeds {} byte limit",
                item.filename, limits.max_file_bytes
            )));
        }

        let rel = sanitize_rel_path(&item.filename)?;
        let adjusted_rel = apply_language_extension(rel, language_override);
        if uploads.len() == 1 && idx == 0 {
            target_label = adjusted_rel.to_string_lossy().to_string();
        }
        let dest = canonical_root.join(&adjusted_rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| ApiError::Internal(format!("failed creating parent dir: {e}")))?;
        }
        fs::write(&dest, &item.bytes)
            .map_err(|e| ApiError::Internal(format!("failed writing uploaded file: {e}")))?;
    }

    let (mut report, _) = engine
        .scan_path_with_options(&canonical_root, include_suppressed, false)
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    normalize_report_paths(&mut report, &canonical_root, root, target_label);
    Ok(report)
}

fn normalize_report_paths(
    report: &mut ScanReport,
    canonical_root: &Path,
    raw_root: &Path,
    target_label: String,
) {
    report.target = target_label;
    for finding in &mut report.findings {
        finding.file_path = strip_temp_prefix(&finding.file_path, canonical_root, raw_root);
        for step in &mut finding.taint_trace {
            step.file_path = strip_temp_prefix(&step.file_path, canonical_root, raw_root);
        }
    }
}

fn strip_temp_prefix(path_str: &str, canonical_root: &Path, raw_root: &Path) -> String {
    let p = Path::new(path_str);
    if let Ok(rel) = p.strip_prefix(canonical_root) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    if let Ok(rel) = p.strip_prefix(raw_root) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    path_str.to_string()
}

fn apply_language_extension(rel: std::path::PathBuf, override_lang: Option<Language>) -> std::path::PathBuf {
    let Some(lang) = override_lang else {
        return rel;
    };
    if Language::from_path(&rel).is_some() {
        return rel;
    }
    let ext = default_extension(lang);
    let mut updated = rel.into_os_string();
    updated.push(".");
    updated.push(ext);
    std::path::PathBuf::from(updated)
}

fn resolve_snippet_target(
    filename: Option<&str>,
    language: Option<Language>,
) -> Result<(Language, String), ApiError> {
    match (filename.map(str::trim).filter(|s| !s.is_empty()), language) {
        (Some(name), Some(lang)) => {
            let safe = sanitize_rel_path(name)?;
            let final_path = apply_language_extension(safe, Some(lang));
            Ok((lang, final_path.to_string_lossy().to_string()))
        }
        (Some(name), None) => {
            let safe = sanitize_rel_path(name)?;
            let lang = Language::from_path(&safe).ok_or_else(|| {
                ApiError::BadRequest(format!(
                    "could not infer language from '{name}'; pass `language` explicitly"
                ))
            })?;
            Ok((lang, safe.to_string_lossy().to_string()))
        }
        (None, Some(lang)) => Ok((lang, format!("snippet.{}", default_extension(lang)))),
        (None, None) => Err(ApiError::BadRequest(
            "provide `language` or a `filename` with a supported extension (.py, .js, .c, .go)"
                .to_string(),
        )),
    }
}

fn parse_language_field(raw: &str) -> Result<Option<Language>, ApiError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "" | "auto" => Ok(None),
        "python" | "py" => Ok(Some(Language::Python)),
        "javascript" | "js" => Ok(Some(Language::JavaScript)),
        "c" => Ok(Some(Language::C)),
        "go" | "golang" => Ok(Some(Language::Go)),
        other => Err(ApiError::BadRequest(format!(
            "unsupported language '{other}'"
        ))),
    }
}

fn default_extension(lang: Language) -> &'static str {
    match lang {
        Language::Python => "py",
        Language::JavaScript => "js",
        Language::C => "c",
        Language::Go => "go",
    }
}
