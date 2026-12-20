//! Streamable HTTP transport (`axum` + `rmcp`) with per-request JWT bearer authentication
//! and role-gated `/admin` endpoints for live in-memory source management & reload.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Extension, Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use hyperd_core::auth::{JwtAuthenticator, UserContext};
use hyperd_core::config::{ConfigLoader, SourceConfig, scrub_secrets};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::audit::record_audit;
use crate::mcp::HyperdMcpServer;
use crate::registry::UnifiedRegistry;

/// Shared state for the Axum HTTP server.
#[derive(Clone)]
pub struct HttpServerState {
    pub registry: Arc<UnifiedRegistry>,
    pub authenticator: Arc<JwtAuthenticator>,
    /// Role required to access `/admin/*` endpoints (defaults to `"admin"`, fail-closed).
    pub admin_role: String,
    /// Optional bootstrap YAML path used when `POST /admin/reload` is called with an empty body.
    pub config_path: Option<PathBuf>,
}

impl HttpServerState {
    pub fn new(registry: Arc<UnifiedRegistry>, authenticator: Arc<JwtAuthenticator>) -> Self {
        Self {
            registry,
            authenticator,
            admin_role: "admin".to_owned(),
            config_path: None,
        }
    }

    pub fn with_admin_role(mut self, role: impl Into<String>) -> Self {
        self.admin_role = role.into();
        self
    }

    pub fn with_config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = Some(path.into());
        self
    }
}

/// Build the Axum router serving `/healthz`, `/readyz`, JWT-protected `/mcp`,
/// and JWT + admin-role-protected `/admin/*`.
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

    let admin_router = Router::new()
        .route("/admin/sources", get(admin_list_sources))
        .route(
            "/admin/sources/{id}",
            put(admin_upsert_source).delete(admin_delete_source),
        )
        .route("/admin/reload", post(admin_reload))
        .with_state(state.clone())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_admin_role_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            jwt_auth_middleware,
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(state)
        .merge(mcp_router)
        .merge(admin_router)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

async fn readyz(State(state): State<HttpServerState>) -> impl IntoResponse {
    let sources = state.registry.get_sources_status();
    let config_version = state.registry.config_version();
    (
        StatusCode::OK,
        Json(json!({ "config_version": config_version, "sources": sources })),
    )
}

async fn admin_list_sources(
    State(state): State<HttpServerState>,
    Extension(user): Extension<UserContext>,
) -> impl IntoResponse {
    let started = Instant::now();
    let sources = state.registry.get_admin_sources();
    let version = state.registry.config_version();
    let extensions = state.registry.extensions().enabled_names();
    record_audit(
        &user,
        "admin.list_sources",
        None,
        Some(sources.len()),
        Some(false),
        started.elapsed().as_millis() as u64,
        "ok",
        None,
    );
    (
        StatusCode::OK,
        Json(json!({
            "version": version,
            "extensions": extensions,
            "sources": sources,
        })),
    )
}

async fn admin_upsert_source(
    State(state): State<HttpServerState>,
    Extension(user): Extension<UserContext>,
    Path(id): Path<String>,
    Json(mut source): Json<SourceConfig>,
) -> Response {
    let started = Instant::now();
    if source.id.is_empty() {
        source.id = id.clone();
    } else if source.id != id {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("Path source id '{id}' does not match payload id '{}'", source.id)
            })),
        )
            .into_response();
    }

    match state.registry.upsert_source(source).await {
        Ok(status) => {
            let version = state.registry.config_version();
            record_audit(
                &user,
                "admin.upsert_source",
                Some(&id),
                Some(1),
                Some(false),
                started.elapsed().as_millis() as u64,
                "ok",
                None,
            );
            (
                StatusCode::OK,
                Json(json!({ "version": version, "id": id, "status": status })),
            )
                .into_response()
        }
        Err(err) => {
            let msg = scrub_secrets(&err.to_string());
            record_audit(
                &user,
                "admin.upsert_source",
                Some(&id),
                None,
                None,
                started.elapsed().as_millis() as u64,
                "error",
                Some(&msg),
            );
            (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
        }
    }
}

async fn admin_delete_source(
    State(state): State<HttpServerState>,
    Extension(user): Extension<UserContext>,
    Path(id): Path<String>,
) -> Response {
    let started = Instant::now();
    match state.registry.remove_source(&id).await {
        Ok(removed) => {
            let version = state.registry.config_version();
            record_audit(
                &user,
                "admin.delete_source",
                Some(&id),
                Some(usize::from(removed)),
                Some(false),
                started.elapsed().as_millis() as u64,
                "ok",
                None,
            );
            let code = if removed {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            (
                code,
                Json(json!({ "version": version, "id": id, "removed": removed })),
            )
                .into_response()
        }
        Err(err) => {
            let msg = scrub_secrets(&err.to_string());
            record_audit(
                &user,
                "admin.delete_source",
                Some(&id),
                None,
                None,
                started.elapsed().as_millis() as u64,
                "error",
                Some(&msg),
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": msg })),
            )
                .into_response()
        }
    }
}

async fn admin_reload(
    State(state): State<HttpServerState>,
    Extension(user): Extension<UserContext>,
    body: String,
) -> Response {
    let started = Instant::now();
    let trimmed = body.trim();
    let result = if !trimmed.is_empty() {
        let base_dir = state
            .config_path
            .as_deref()
            .and_then(std::path::Path::parent);
        match ConfigLoader::from_yaml_str(trimmed, base_dir, None) {
            Ok(cfg) => state.registry.reload_config(cfg).await,
            Err(err) => Err(err.into()),
        }
    } else if let Some(path) = &state.config_path {
        state.registry.reload_from_path(path).await
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "Reload requires a YAML/JSON request body or a configured --config path."
            })),
        )
            .into_response();
    };

    match result {
        Ok(sources) => {
            let version = state.registry.config_version();
            record_audit(
                &user,
                "admin.reload",
                None,
                Some(sources.len()),
                Some(false),
                started.elapsed().as_millis() as u64,
                "ok",
                None,
            );
            (
                StatusCode::OK,
                Json(json!({ "version": version, "sources": sources })),
            )
                .into_response()
        }
        Err(err) => {
            let msg = scrub_secrets(&err.to_string());
            record_audit(
                &user,
                "admin.reload",
                None,
                None,
                None,
                started.elapsed().as_millis() as u64,
                "error",
                Some(&msg),
            );
            (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
        }
    }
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

async fn require_admin_role_middleware(
    State(state): State<HttpServerState>,
    req: Request,
    next: Next,
) -> Response {
    let required = state.admin_role.trim();
    if required.is_empty() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Admin API is disabled (empty admin_role)." })),
        )
            .into_response();
    }
    let Some(user) = req.extensions().get::<UserContext>() else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthenticated request." })),
        )
            .into_response();
    };
    if !user.has_any_role(&[required.to_owned()]) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": format!("Admin role '{required}' required.") })),
        )
            .into_response();
    }
    next.run(req).await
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
