//! Local loopback-only Web UI and HTTP JSON API for `ringobom`.
//!
//! Calls `ringobom-core` directly and serves embedded zero-CDN static assets.

pub mod assets;
pub mod error;
pub mod routes;
pub mod security;
pub mod state;

use std::net::{Ipv4Addr, SocketAddr};

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{get, post};
use tokio::net::TcpListener;

use crate::security::security_middleware;
use crate::state::{AppState, MAX_UPLOAD_BYTES};

/// Builds the full `axum::Router` with all API routes, embedded assets, and security middleware.
pub fn build_router(state: AppState) -> Router {
    let upload_route = Router::new()
        .route("/api/snapshots/upload", post(routes::upload_snapshot))
        // Allow our handler to read and enforce MAX_UPLOAD_BYTES with a uniform JSON 413 envelope.
        .layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES + 1024));

    Router::new()
        .route("/", get(assets::serve_index))
        .route("/assets/{*path}", get(assets::serve_asset))
        .route("/api/health", get(routes::get_health))
        .route("/api/snapshots", get(routes::list_snapshots))
        .route("/api/snapshot", get(routes::get_snapshot))
        .route("/api/scan", post(routes::run_live_scan))
        .route("/api/components", get(routes::get_components))
        .route("/api/updates", post(routes::run_updates_check))
        .route("/api/audit", get(routes::get_audit))
        .route("/api/diff", post(routes::compute_diff))
        .route("/api/export", get(routes::get_export))
        .route("/api/search", get(routes::get_search))
        .route("/api/graph", get(routes::get_graph))
        .merge(upload_route)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .with_state(state)
}

/// Binds strictly to `127.0.0.1:<port>` and serves until `SIGINT` or `SIGTERM`.
pub async fn serve_loopback<F>(mut state: AppState, port: u16, on_ready: F) -> Result<()>
where
    F: FnOnce(SocketAddr),
{
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind loopback server on {bind_addr}"))?;
    let local_addr = listener
        .local_addr()
        .context("failed to determine bound loopback address")?;

    state.expected_port = Some(local_addr.port());
    let router = build_router(state);
    on_ready(local_addr);

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("local web server exited with error")
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
