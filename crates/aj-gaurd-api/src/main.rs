use aj_gaurd_api::build_router;
use aj_gaurd_engine::Engine;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let engine = match std::env::var("AJ_GAURD_RULES_DIR") {
        Ok(dir) => Engine::from_rules_dir(Path::new(&dir))?,
        Err(_) => Engine::from_builtin()?,
    };

    let web_dist = std::env::var("AJ_GAURD_WEB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("web/dist"));

    let addr: SocketAddr = std::env::var("AJ_GAURD_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()?;

    let app = build_router(Arc::new(engine), Some(&web_dist));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("aj-gaurd-api listening on http://{addr}");
    axum::serve(listener, app).await?;
    Ok(())
}
