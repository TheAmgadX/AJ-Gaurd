use aj_gaurd_engine::Engine;
use aj_gaurd_lsp::Backend;
use std::path::PathBuf;
use std::sync::Arc;
use tower_lsp_server::{LspService, Server};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    // Keep stdout 100% clean for LSP JSON-RPC; send all logs to stderr.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::from_default_env())
        .with_ansi(false)
        .init();

    let engine = match load_lsp_engine() {
        Ok(engine) => Arc::new(engine),
        Err(err) => {
            tracing::error!("failed to initialize AJ-Gaurd engine: {err}");
            std::process::exit(1);
        }
    };

    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    let (service, socket) = LspService::new(|client| Backend::new(client, Arc::clone(&engine)));
    Server::new(stdin, stdout, socket).serve(service).await;
}

fn load_lsp_engine() -> Result<Engine, aj_gaurd_engine::EngineError> {
    if let Ok(env_dir) = std::env::var("AJ_GAURD_RULES_DIR") {
        let p = PathBuf::from(env_dir);
        if p.is_dir() {
            return Engine::from_rules_dir(&p);
        }
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let adjacent = dir.join("rules");
        if adjacent.is_dir() {
            return Engine::from_rules_dir(&adjacent);
        }
    }

    Engine::from_builtin()
}
