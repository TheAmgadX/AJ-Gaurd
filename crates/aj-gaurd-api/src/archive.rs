use crate::error::ApiError;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use zip::ZipArchive;

/// Resource limits applied to uploaded archives and source files.
#[derive(Debug, Clone, Copy)]
pub struct ArchiveLimits {
    pub max_upload_bytes: usize,
    pub max_entries: usize,
    pub max_file_bytes: usize,
    pub max_total_bytes: usize,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_upload_bytes: 25 * 1024 * 1024,
            max_entries: 1000,
            max_file_bytes: 2 * 1024 * 1024,
            max_total_bytes: 50 * 1024 * 1024,
        }
    }
}

/// Validate that a user-supplied relative path contains no traversal or root components.
pub fn sanitize_rel_path(raw: &str) -> Result<PathBuf, ApiError> {
    let normalized = raw.replace('\\', "/");
    if normalized.trim().is_empty() {
        return Err(ApiError::BadRequest("empty file name".to_string()));
    }
    let path = Path::new(&normalized);
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains('\0') {
                    return Err(ApiError::UnsafeArchivePath(raw.to_string()));
                }
                clean.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ApiError::UnsafeArchivePath(raw.to_string()));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(ApiError::UnsafeArchivePath(raw.to_string()));
    }
    Ok(clean)
}

/// Safely extract a `.zip` archive into `dest_dir`, blocking Zip-Slip and ZIP-bomb payloads.
pub fn extract_zip_safely(
    zip_bytes: &[u8],
    dest_dir: &Path,
    limits: ArchiveLimits,
) -> Result<usize, ApiError> {
    if zip_bytes.len() > limits.max_upload_bytes {
        return Err(ApiError::PayloadTooLarge(format!(
            "archive exceeds {} byte upload limit",
            limits.max_upload_bytes
        )));
    }

    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| ApiError::BadRequest(format!("invalid zip archive: {e}")))?;

    if archive.len() > limits.max_entries {
        return Err(ApiError::PayloadTooLarge(format!(
            "archive contains {} entries (limit: {})",
            archive.len(),
            limits.max_entries
        )));
    }

    let canonical_root = fs::canonicalize(dest_dir)
        .map_err(|e| ApiError::Internal(format!("failed to canonicalize temp dir: {e}")))?;

    let mut total_uncompressed: usize = 0;
    let mut extracted_files: usize = 0;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| ApiError::BadRequest(format!("corrupt zip entry #{idx}: {e}")))?;

        let raw_name = entry.name().to_string();
        if entry.unix_mode().is_some_and(|m| (m & 0o170000) == 0o120000) {
            return Err(ApiError::UnsafeArchivePath(raw_name));
        }

        let Some(enclosed) = entry.enclosed_name() else {
            return Err(ApiError::UnsafeArchivePath(raw_name));
        };
        let rel_path = enclosed.to_path_buf();

        if entry.is_dir() {
            let dir_path = canonical_root.join(&rel_path);
            fs::create_dir_all(&dir_path)
                .map_err(|e| ApiError::Internal(format!("failed to create directory: {e}")))?;
            continue;
        }

        let mut buf = Vec::new();
        let read_limit = (limits.max_file_bytes + 1) as u64;
        entry
            .by_ref()
            .take(read_limit)
            .read_to_end(&mut buf)
            .map_err(|e| ApiError::BadRequest(format!("failed to read zip entry {raw_name}: {e}")))?;

        if buf.len() > limits.max_file_bytes {
            return Err(ApiError::PayloadTooLarge(format!(
                "zip entry '{raw_name}' exceeds {} byte limit",
                limits.max_file_bytes
            )));
        }

        total_uncompressed = total_uncompressed
            .checked_add(buf.len())
            .ok_or_else(|| ApiError::PayloadTooLarge("archive size overflow".to_string()))?;
        if total_uncompressed > limits.max_total_bytes {
            return Err(ApiError::PayloadTooLarge(format!(
                "extracted archive exceeds {} byte total limit",
                limits.max_total_bytes
            )));
        }

        let out_path = canonical_root.join(&rel_path);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| ApiError::Internal(format!("failed to create parent dir: {e}")))?;
            let canonical_parent = fs::canonicalize(parent)
                .map_err(|e| ApiError::Internal(format!("canonicalize parent failed: {e}")))?;
            if !canonical_parent.starts_with(&canonical_root) {
                return Err(ApiError::UnsafeArchivePath(raw_name));
            }
        }

        fs::write(&out_path, &buf)
            .map_err(|e| ApiError::Internal(format!("failed to write extracted file: {e}")))?;
        extracted_files += 1;
    }

    Ok(extracted_files)
}
