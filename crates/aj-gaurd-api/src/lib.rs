pub mod archive;
pub mod error;
pub mod routes;

use archive::ArchiveLimits;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::Router;
use routes::{AppState, health_handler, scan_code_handler, scan_upload_handler};
use std::path::Path;
use std::sync::Arc;
use aj_gaurd_engine::Engine;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};

/// Build the `axum` router with optional static `web_dist` SPA fallback.
pub fn build_router(engine: Arc<Engine>, web_dist: Option<&Path>) -> Router {
    let limits = ArchiveLimits::default();
    let state = AppState { engine, limits };

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let api_router = Router::new()
        .route("/api/health", get(health_handler))
        .route("/api/scan/code", post(scan_code_handler))
        .route("/api/scan/upload", post(scan_upload_handler))
        .layer(DefaultBodyLimit::max(limits.max_upload_bytes))
        .layer(cors)
        .with_state(state);

    if let Some(dist_dir) = web_dist.filter(|d| d.is_dir()) {
        let index_file = dist_dir.join("index.html");
        let spa = ServeDir::new(dist_dir).not_found_service(ServeFile::new(index_file));
        api_router.fallback_service(spa)
    } else {
        api_router
    }
}
