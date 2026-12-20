use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use hyperd_connectors::MemoryConnector;
use hyperd_core::auth::{JwtAuthenticator, UserContext};
use hyperd_core::config::{
    ColumnConfig, ConnectionsFile, DbConfig, DbObjectConfig, SourceConfig, TablePolicy,
};
use hyperd_server::{
    HttpServerState, HyperdMcpServer, SourceStatus, UnifiedRegistry, build_router,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use serde_json::{Map, Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as TowerServiceExt;

const TEST_SECRET: &[u8] = b"super-secret-test-signing-key-32-bytes-min";

fn make_user(roles: &[&str], user_id: &str, tenant_id: &str) -> UserContext {
    UserContext::new(user_id, tenant_id, roles.iter().copied(), BTreeMap::new())
}

fn build_demo_registry() -> Arc<UnifiedRegistry> {
    let mut sales_src = SourceConfig::new("sales_db", "memory");
    sales_src.allowed_roles = vec!["admin".to_owned(), "viewer".to_owned()];
    sales_src.policies.insert(
        "orders".to_owned(),
        TablePolicy {
            row_filter_column: Some("tenant_id".to_owned()),
            row_filter_claim: Some("tenant_id".to_owned()),
            masked_columns: BTreeMap::from([("viewer".to_owned(), vec!["margin".to_owned()])]),
        },
    );
    sales_src.db_schema = Some(DbConfig {
        database: Some("sales".to_owned()),
        default_schema: Some("public".to_owned()),
        allowed_roles: vec!["admin".to_owned(), "viewer".to_owned()],
        objects: vec![DbObjectConfig {
            name: "orders".to_owned(),
            schema: None,
            r#type: "table".to_owned(),
            description: Some("Customer orders".to_owned()),
            allowed_roles: None,
            columns: vec![
                ColumnConfig {
                    name: "order_id".to_owned(),
                    r#type: "integer".to_owned(),
                    description: None,
                    allowed_roles: None,
                },
                ColumnConfig {
                    name: "tenant_id".to_owned(),
                    r#type: "text".to_owned(),
                    description: None,
                    allowed_roles: None,
                },
                ColumnConfig {
                    name: "amount".to_owned(),
                    r#type: "integer".to_owned(),
                    description: None,
                    allowed_roles: None,
                },
                ColumnConfig {
                    name: "margin".to_owned(),
                    r#type: "text".to_owned(),
                    description: None,
                    allowed_roles: None,
                },
            ],
        }],
    });

    let mut catalog_src = SourceConfig::new("catalog_db", "memory");
    catalog_src.allowed_roles = vec!["admin".to_owned(), "viewer".to_owned()];

    let mut degraded_src = SourceConfig::new("offline_db", "mcp_stdio");
    degraded_src.allowed_roles = vec!["admin".to_owned()];

    let cfg = ConnectionsFile {
        extensions: Vec::new(),
        sources: vec![sales_src.clone(), catalog_src.clone(), degraded_src],
    };
    let registry = Arc::new(UnifiedRegistry::new(cfg));

    let sales_conn = MemoryConnector::new(sales_src)
        .add_json_rows(
            "orders",
            &[
                json!({"order_id": 1, "tenant_id": "t1", "amount": 100, "margin": "25%"}),
                json!({"order_id": 2, "tenant_id": "t2", "amount": 999, "margin": "50%"}),
            ],
        )
        .expect("sales conn");
    let catalog_conn = MemoryConnector::new(catalog_src)
        .add_json_rows("products", &[json!({"order_id": 1, "sku": "WIDGET-A"})])
        .expect("catalog conn");

    registry.register_connector("sales_db", Arc::new(sales_conn));
    registry.register_connector("catalog_db", Arc::new(catalog_conn));
    registry
}

#[tokio::test]
async fn unified_registry_probe_degraded_isolation_and_federation() {
    let registry = build_demo_registry();
    registry.startup().await;

    let statuses = registry.get_sources_status();
    assert!(matches!(
        statuses.get("sales_db"),
        Some(SourceStatus::Ready { .. })
    ));
    assert!(matches!(
        statuses.get("catalog_db"),
        Some(SourceStatus::Ready { .. })
    ));
    assert!(matches!(
        statuses.get("offline_db"),
        Some(SourceStatus::Degraded { .. })
    ));

    let viewer = make_user(&["viewer"], "alice", "t1");
    let federated = registry
        .execute_federated_sql(
            "SELECT o.order_id, o.amount, o.margin, p.sku \
             FROM orders o JOIN products p ON o.order_id = p.order_id",
            &viewer,
        )
        .await
        .expect("federated join");

    assert_eq!(
        federated.rows,
        vec![json!({
            "order_id": 1,
            "amount": 100,
            "margin": "***REDACTED***",
            "sku": "WIDGET-A"
        })]
    );

    registry.shutdown().await;
}

#[tokio::test]
async fn rmcp_end_to_end_stdio_duplex_tools_and_governance() {
    let registry = build_demo_registry();
    registry.startup().await;

    let viewer = make_user(&["viewer"], "alice", "t1");
    let server = HyperdMcpServer::new_stdio(Arc::clone(&registry), viewer);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let running = server.serve(server_io).await.expect("serve");
        let _ = running.waiting().await;
    });

    let client = ().serve(client_io).await.expect("connect client");

    // 1. list_tools includes built-in tools + authorized dynamic tools
    let listed = client.list_tools(None).await.expect("list_tools");
    let names: Vec<&str> = listed.tools.iter().map(|t| t.name.as_ref()).collect();
    assert!(names.contains(&"list_sources"));
    assert!(names.contains(&"get_schema"));
    assert!(names.contains(&"execute_sql"));
    assert!(names.contains(&"sales_db__execute_sql"));

    // 2. list_sources only shows authorized sources (viewer cannot see admin-only offline_db)
    let resp = client
        .call_tool(CallToolRequestParams::new("list_sources"))
        .await
        .expect("list_sources");
    let text = extract_text(resp);
    let parsed: Value = serde_json::from_str(&text).expect("json");
    let ids: Vec<&str> = parsed["sources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["id"].as_str())
        .collect();
    assert!(ids.contains(&"sales_db"));
    assert!(ids.contains(&"catalog_db"));
    assert!(!ids.contains(&"offline_db"));

    // 3. execute_sql against sales_db enforces RLS (t1 only) + masking (margin redacted)
    let mut args = Map::new();
    args.insert("source_id".to_owned(), json!("sales_db"));
    args.insert(
        "sql".to_owned(),
        json!("SELECT order_id, amount, margin FROM orders"),
    );
    let resp = client
        .call_tool(CallToolRequestParams::new("execute_sql").with_arguments(args))
        .await
        .expect("execute_sql");
    let parsed: Value = serde_json::from_str(&extract_text(resp)).expect("json");
    assert_eq!(
        parsed["rows"],
        json!([{"order_id": 1, "amount": 100, "margin": "***REDACTED***"}])
    );

    // 4. Non-read-only SQL is rejected
    let mut bad_args = Map::new();
    bad_args.insert("sql".to_owned(), json!("DROP TABLE orders"));
    let err = client
        .call_tool(CallToolRequestParams::new("execute_sql").with_arguments(bad_args))
        .await;
    assert!(err.is_err());

    client.cancel().await.expect("cancel client");
    server_task.abort();
    registry.shutdown().await;
}

#[tokio::test]
async fn http_router_health_and_jwt_auth_middleware() {
    let registry = build_demo_registry();
    registry.startup().await;

    let auth = Arc::new(JwtAuthenticator::hs256(TEST_SECRET).expect("jwt"));
    let cancel = CancellationToken::new();
    let app = build_router(
        HttpServerState::new(Arc::clone(&registry), auth),
        cancel.clone(),
    );

    // /healthz is unauthenticated
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("healthz");
    assert_eq!(resp.status(), StatusCode::OK);

    // /readyz reports source statuses
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("readyz");
    assert_eq!(resp.status(), StatusCode::OK);

    // /mcp without token -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("mcp unauth");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // /mcp with invalid token -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, "Bearer invalid.jwt.token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("mcp bad jwt");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // /mcp with valid JWT passes auth middleware (reaches StreamableHttpService)
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let token = encode(
        &Header::new(Algorithm::HS256),
        &json!({"sub": "alice", "tenant_id": "t1", "roles": ["viewer"], "exp": exp}),
        &EncodingKey::from_secret(TEST_SECRET),
    )
    .expect("sign jwt");
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:8080")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "test-client", "version": "0.1.0"}
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .expect("mcp valid jwt");
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .expect("read body");
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected body: {}",
        String::from_utf8_lossy(&body)
    );

    cancel.cancel();
    registry.shutdown().await;
}

fn extract_text(res: CallToolResult) -> String {
    res.content
        .into_iter()
        .filter_map(|c| c.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn admin_http_endpoints_enforce_rbac_and_live_reload_config_store() {
    let registry = Arc::new(UnifiedRegistry::empty());
    registry.startup().await;

    let auth = Arc::new(JwtAuthenticator::hs256(TEST_SECRET).expect("jwt"));
    let cancel = CancellationToken::new();
    let app = build_router(
        HttpServerState::new(Arc::clone(&registry), auth),
        cancel.clone(),
    );

    let sign_token = |sub: &str, tenant_id: &str, roles: &[&str]| -> String {
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        encode(
            &Header::new(Algorithm::HS256),
            &json!({
                "sub": sub,
                "tenant_id": tenant_id,
                "roles": roles,
                "exp": exp,
            }),
            &EncodingKey::from_secret(TEST_SECRET),
        )
        .expect("encode jwt")
    };

    let viewer_token = sign_token("v1", "t1", &["viewer"]);
    let admin_token = sign_token("a1", "t1", &["admin"]);

    // 1. Unauthenticated -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/sources")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Non-admin JWT -> 403 Forbidden
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/sources")
                .header("authorization", format!("Bearer {viewer_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 3. Admin PUT /admin/sources/live_mem -> 200 and increments config_version
    let initial_version = registry.config_version();
    let upsert_body = serde_json::to_string(&json!({
        "id": "live_mem",
        "type": "memory",
        "allowed_roles": ["admin", "viewer"]
    }))
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/admin/sources/live_mem")
                .header("authorization", format!("Bearer {admin_token}"))
                .header("content-type", "application/json")
                .body(Body::from(upsert_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(registry.config_version(), initial_version + 1);

    // 4. Admin GET /admin/sources lists live_mem
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/sources")
                .header("authorization", format!("Bearer {admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let listed: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(listed["sources"].as_array().unwrap().len(), 1);
    assert_eq!(listed["sources"][0]["id"], "live_mem");

    // 5. Admin POST /admin/reload with inline YAML replaces in-memory store atomically
    let reload_yaml =
        "sources:\n  - id: reloaded_src\n    type: memory\n    allowed_roles: [admin]\n";
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/reload")
                .header("authorization", format!("Bearer {admin_token}"))
                .body(Body::from(reload_yaml))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(registry.config_store().get("live_mem").is_none());
    assert!(registry.config_store().get("reloaded_src").is_some());

    // 6. Admin DELETE /admin/sources/reloaded_src -> 200
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/admin/sources/reloaded_src")
                .header("authorization", format!("Bearer {admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(registry.config_store().get("reloaded_src").is_none());

    cancel.cancel();
}
