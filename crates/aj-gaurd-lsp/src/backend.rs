use crate::diagnostics::{finding_to_diagnostic, findings_to_code_actions, findings_to_hover};
use crate::position::{path_to_uri, uri_to_path};
use crate::workspace::{
    WorkspaceState, scan_live_buffer_blocking, scan_saved_file_blocking, scan_workspace_blocking,
};
use aj_gaurd_engine::{Engine, Language};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tower_lsp_server::jsonrpc::Result;
use tower_lsp_server::ls_types::*;
use tower_lsp_server::{Client, LanguageServer};

const DEBOUNCE_MS: u64 = 250;

/// Native LSP backend bridging Zed/LSP JSON-RPC requests to `aj-gaurd-engine`.
pub struct Backend {
    pub client: Client,
    pub engine: Arc<Engine>,
    pub state: Arc<RwLock<WorkspaceState>>,
}

impl Backend {
    pub fn new(client: Client, engine: Arc<Engine>) -> Self {
        Self {
            client,
            engine,
            state: Arc::new(RwLock::new(WorkspaceState::default())),
        }
    }

    async fn run_live_scan(&self, uri: Uri, source: String) {
        let Some(path) = uri_to_path(&uri) else {
            return;
        };
        let Some(lang) = Language::from_path(&path) else {
            return;
        };

        let graph = {
            let guard = self.state.read().await;
            Arc::clone(&guard.graph)
        };

        let engine = Arc::clone(&self.engine);
        let path_clone = path.clone();
        let source_clone = source.clone();
        let Ok(Ok(findings)) = tokio::task::spawn_blocking(move || {
            scan_live_buffer_blocking(&engine, &graph, &path_clone, lang, &source_clone)
        })
        .await
        else {
            return;
        };

        let diags: Vec<Diagnostic> = findings
            .iter()
            .filter(|f| !f.suppressed)
            .map(|f| finding_to_diagnostic(&source, f))
            .collect();

        {
            let mut guard = self.state.write().await;
            let key = path.to_string_lossy().to_string();
            guard.findings_by_path.insert(key, findings);
            guard.published_uris.insert(uri.clone());
        }

        self.client.publish_diagnostics(uri, diags, None).await;
    }

    async fn run_saved_scan(&self, uri: Uri, source: String) {
        let Some(path) = uri_to_path(&uri) else {
            return;
        };
        let Some(lang) = Language::from_path(&path) else {
            return;
        };

        let (root_path, mut cache_opt) = {
            let mut guard = self.state.write().await;
            let mut cache = guard.cache.take();
            if let Some(ref mut store) = cache
                && store.graph.nodes.is_empty()
                && !guard.graph.nodes.is_empty()
            {
                store.graph = (*guard.graph).clone();
            }
            (guard.root_path.clone(), cache)
        };

        let engine = Arc::clone(&self.engine);
        let path_clone = path.clone();
        let source_clone = source.clone();
        let Ok(Ok((mut new_cache, updated_files))) = tokio::task::spawn_blocking(move || {
            scan_saved_file_blocking(
                &engine,
                root_path.as_deref(),
                cache_opt.take(),
                &path_clone,
                lang,
                &source_clone,
            )
        })
        .await
        else {
            return;
        };

        let mut to_publish = Vec::new();
        {
            let mut guard = self.state.write().await;
            guard.graph = Arc::new(std::mem::take(&mut new_cache.graph));
            guard.cache = Some(new_cache);

            for (path_key, findings) in updated_files {
                guard.findings_by_path.insert(path_key.clone(), findings.clone());
                let p = Path::new(&path_key);
                if let Some(target_uri) = path_to_uri(p) {
                    let text = guard
                        .open_docs
                        .get(&target_uri)
                        .cloned()
                        .or_else(|| fs::read_to_string(p).ok())
                        .unwrap_or_default();
                    let diags: Vec<Diagnostic> = findings
                        .iter()
                        .filter(|f| !f.suppressed)
                        .map(|f| finding_to_diagnostic(&text, f))
                        .collect();
                    guard.published_uris.insert(target_uri.clone());
                    to_publish.push((target_uri, diags));
                }
            }
        }

        for (target_uri, diags) in to_publish {
            self.client.publish_diagnostics(target_uri, diags, None).await;
        }
    }

    async fn run_initial_workspace_scan(&self, root: std::path::PathBuf) {
        let engine = Arc::clone(&self.engine);
        let root_clone = root.clone();
        let Ok(Ok((mut cache, by_path, batch))) =
            tokio::task::spawn_blocking(move || scan_workspace_blocking(&engine, &root_clone)).await
        else {
            tracing::warn!("workspace scan failed for {}", root.display());
            return;
        };

        let stale_uris: Vec<Uri>;
        let filtered_updates: Vec<(Uri, Vec<Diagnostic>)>;
        let open_to_refresh: Vec<(Uri, String)>;
        {
            let mut guard = self.state.write().await;
            guard.graph = Arc::new(std::mem::take(&mut cache.graph));
            guard.cache = Some(cache);

            // Never overwrite fresh live-buffer findings for documents already opened via `didOpen`.
            for (path_key, findings) in by_path {
                let already_open = path_to_uri(Path::new(&path_key))
                    .is_some_and(|u| guard.open_docs.contains_key(&u));
                if !already_open {
                    guard.findings_by_path.insert(path_key, findings);
                }
            }

            filtered_updates = batch
                .updates
                .into_iter()
                .filter(|(u, _)| !guard.open_docs.contains_key(u))
                .collect();

            let new_uris: std::collections::HashSet<Uri> =
                filtered_updates.iter().map(|(u, _)| u.clone()).collect();
            stale_uris = guard
                .published_uris
                .difference(&new_uris)
                .filter(|u| !guard.open_docs.contains_key(*u))
                .cloned()
                .collect();
            for u in &new_uris {
                guard.published_uris.insert(u.clone());
            }

            open_to_refresh = guard
                .open_docs
                .iter()
                .map(|(u, text)| (u.clone(), text.clone()))
                .collect();
        }

        for (uri, diags) in filtered_updates {
            self.client.publish_diagnostics(uri, diags, None).await;
        }
        // Clear Project Panel badges on any previously flagged files that are now clean.
        for uri in stale_uris {
            self.client.publish_diagnostics(uri, Vec::new(), None).await;
        }
        // Re-scan already-open buffers against the newly built workspace graph so
        // cross-file findings appear even if `didOpen` arrived before workspace scan finished.
        for (uri, text) in open_to_refresh {
            self.run_live_scan(uri, text).await;
        }
    }
}

impl LanguageServer for Backend {
    async fn initialize(&self, params: InitializeParams) -> Result<InitializeResult> {
        let root_path = params
            .workspace_folders
            .as_ref()
            .and_then(|wf| wf.first())
            .and_then(|f| uri_to_path(&f.uri))
            .or_else(|| {
                #[allow(deprecated)]
                params.root_uri.as_ref().and_then(uri_to_path)
            });

        {
            let mut guard = self.state.write().await;
            guard.root_path = root_path;
        }

        Ok(InitializeResult {
            offset_encoding: None,
            server_info: Some(ServerInfo {
                name: "aj-gaurd-lsp".to_string(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
            }),
            capabilities: ServerCapabilities {
                position_encoding: Some(PositionEncodingKind::UTF16),
                text_document_sync: Some(TextDocumentSyncCapability::Options(
                    TextDocumentSyncOptions {
                        open_close: Some(true),
                        change: Some(TextDocumentSyncKind::FULL),
                        save: Some(TextDocumentSyncSaveOptions::SaveOptions(SaveOptions {
                            include_text: Some(true),
                        })),
                        ..Default::default()
                    },
                )),
                hover_provider: Some(HoverProviderCapability::Simple(true)),
                code_action_provider: Some(CodeActionProviderCapability::Simple(true)),
                ..Default::default()
            },
        })
    }

    async fn initialized(&self, _: InitializedParams) {
        tracing::info!("aj-gaurd-lsp initialized");
        let root = { self.state.read().await.root_path.clone() };
        if let Some(root_dir) = root {
            let client = self.client.clone();
            let engine = Arc::clone(&self.engine);
            let state = Arc::clone(&self.state);
            tokio::spawn(async move {
                let helper = Backend {
                    client,
                    engine,
                    state,
                };
                helper.run_initial_workspace_scan(root_dir).await;
            });
        }
    }

    async fn shutdown(&self) -> Result<()> {
        let mut guard = self.state.write().await;
        for (_, handle) in guard.debounce_tasks.drain() {
            handle.abort();
        }
        Ok(())
    }

    async fn did_open(&self, params: DidOpenTextDocumentParams) {
        let uri = params.text_document.uri;
        let text = params.text_document.text;
        {
            let mut guard = self.state.write().await;
            guard.open_docs.insert(uri.clone(), text.clone());
        }
        self.run_live_scan(uri, text).await;
    }

    async fn did_change(&self, params: DidChangeTextDocumentParams) {
        let uri = params.text_document.uri;
        let Some(change) = params.content_changes.into_iter().last() else {
            return;
        };
        let text = change.text;

        let client = self.client.clone();
        let engine = Arc::clone(&self.engine);
        let state = Arc::clone(&self.state);
        let uri_clone = uri.clone();
        let text_clone = text.clone();

        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(DEBOUNCE_MS)).await;
            let helper = Backend {
                client,
                engine,
                state,
            };
            helper.run_live_scan(uri_clone, text_clone).await;
        });

        let mut guard = self.state.write().await;
        guard.open_docs.insert(uri.clone(), text);
        if let Some(prev) = guard.debounce_tasks.insert(uri, handle) {
            prev.abort();
        }
    }

    async fn did_save(&self, params: DidSaveTextDocumentParams) {
        let uri = params.text_document.uri;
        let text = {
            let mut guard = self.state.write().await;
            if let Some(handle) = guard.debounce_tasks.remove(&uri) {
                handle.abort();
            }
            if let Some(t) = params.text {
                guard.open_docs.insert(uri.clone(), t.clone());
                Some(t)
            } else {
                guard.open_docs.get(&uri).cloned()
            }
        };

        let Some(source) = text.or_else(|| uri_to_path(&uri).and_then(|p| fs::read_to_string(p).ok())) else {
            return;
        };
        self.run_saved_scan(uri, source).await;
    }

    async fn did_close(&self, params: DidCloseTextDocumentParams) {
        let mut guard = self.state.write().await;
        guard.open_docs.remove(&params.text_document.uri);
        if let Some(handle) = guard.debounce_tasks.remove(&params.text_document.uri) {
            handle.abort();
        }
    }

    async fn hover(&self, params: HoverParams) -> Result<Option<Hover>> {
        let uri = params.text_document_position_params.text_document.uri;
        let pos = params.text_document_position_params.position;
        let Some(path) = uri_to_path(&uri) else {
            return Ok(None);
        };
        let key = path.to_string_lossy().to_string();

        let guard = self.state.read().await;
        let Some(source) = guard.open_docs.get(&uri) else {
            return Ok(None);
        };
        let Some(findings) = guard.findings_by_path.get(&key) else {
            return Ok(None);
        };
        Ok(findings_to_hover(source, pos, findings))
    }

    async fn code_action(&self, params: CodeActionParams) -> Result<Option<CodeActionResponse>> {
        let uri = params.text_document.uri;
        let Some(path) = uri_to_path(&uri) else {
            return Ok(None);
        };
        let key = path.to_string_lossy().to_string();

        let guard = self.state.read().await;
        let Some(source) = guard.open_docs.get(&uri) else {
            return Ok(None);
        };
        let Some(findings) = guard.findings_by_path.get(&key) else {
            return Ok(None);
        };

        let actions = findings_to_code_actions(&uri, source, params.range, findings);
        if actions.is_empty() {
            Ok(None)
        } else {
            Ok(Some(actions))
        }
    }
}
