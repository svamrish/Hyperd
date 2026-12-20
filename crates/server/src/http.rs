//! Streamable HTTP transport (`axum` + `rmcp`) with per-request JWT bearer authentication.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use hyperd_core::auth::JwtAuthenticator;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::mcp::HyperdMcpServer;
use crate::registry::UnifiedRegistry;

/// Shared state for the Axum HTTP server.
#[derive(Clone)]
pub struct HttpServerState {
    pub registry: Arc<UnifiedRegistry>,
    pub authenticator: Arc<JwtAuthenticator>,
}

/// Build the Axum router serving `/healthz`, `/readyz`, and JWT-protected `/mcp`.
pub fn build_router(state: HttpServerState, cancellation_token: CancellationToken) -> Router {
    let registry_for_mcp = Arc::clone(&state.registry);
    let mut http_cfg = StreamableHttpServerConfig::default();
    http_cfg.cancellation_token = cancellation_token;

    let mcp_service = StreamableHttpService::new(
        move || Ok(HyperdMcpServer::new_http(Arc::clone(&registry_for_mcp))),
        Arc::new(LocalSessionManager::default()),
        http_cfg,
    );

    let mcp_router =
        Router::new()
            .nest_service("/mcp", mcp_service)
            .layer(middleware::from_fn_with_state(
                state.clone(),
                jwt_auth_middleware,
            ));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(state)
        .merge(mcp_router)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

async fn readyz(State(state): State<HttpServerState>) -> impl IntoResponse {
    let sources = state.registry.get_sources_status();
    (StatusCode::OK, Json(json!({ "sources": sources })))
}

async fn jwt_auth_middleware(
    State(state): State<HttpServerState>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(token) = extract_bearer_token(req.headers().get(header::AUTHORIZATION)) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Missing or malformed Authorization Bearer token." })),
        )
            .into_response();
    };

    match state.authenticator.decode(token) {
        Ok(user) => {
            req.extensions_mut().insert(user);
            next.run(req).await
        }
        Err(err) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

fn extract_bearer_token(header_val: Option<&HeaderValue>) -> Option<&str> {
    let raw = header_val?.to_str().ok()?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let trimmed = token.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}
