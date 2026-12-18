use crate::cache::CacheStore;
use std::fs;
use std::path::{Path, PathBuf};

const CACHE_DIR_NAME: &str = ".aj-gaurd";
const CACHE_FILE_NAME: &str = "cache.json";

pub fn cache_file_path(workspace_root: &Path) -> PathBuf {
    workspace_root.join(CACHE_DIR_NAME).join(CACHE_FILE_NAME)
}

/// Load a persisted `.aj-gaurd/cache.json` if it exists, parses cleanly, and matches `rules_hash`.
pub fn load_cache(workspace_root: &Path, rules_hash: &str) -> Option<CacheStore> {
    let path = cache_file_path(workspace_root);
    let raw = fs::read_to_string(path).ok()?;
    let store: CacheStore = serde_json::from_str(&raw).ok()?;
    if store.schema_version != CacheStore::SCHEMA_VERSION || store.rules_hash != rules_hash {
        return None;
    }
    Some(store)
}

/// Atomically persist `CacheStore` into `<workspace_root>/.aj-gaurd/cache.json`.
pub fn save_cache(workspace_root: &Path, store: &CacheStore) -> std::io::Result<()> {
    let dir = workspace_root.join(CACHE_DIR_NAME);
    fs::create_dir_all(&dir)?;

    let final_path = dir.join(CACHE_FILE_NAME);
    let tmp_path = dir.join("cache.json.tmp");
    let json = serde_json::to_string(store)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    fs::write(&tmp_path, json)?;
    fs::rename(&tmp_path, &final_path)?;
    Ok(())
}
