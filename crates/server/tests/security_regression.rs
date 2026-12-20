use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

use hyperd_connectors::MemoryConnector;
use hyperd_core::auth::UserContext;
use hyperd_core::config::{
    ColumnConfig, ConnectionsFile, DbConfig, DbObjectConfig, SourceConfig, StorageConfig,
    TablePolicy, scrub_secrets,
};
use hyperd_server::{HyperdMcpServer, SourceStatus, UnifiedRegistry};
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

#[test]
fn scrub_secrets_redacts_dsn_bearer_kv_and_aws_keys() {
    let raw = "failed connecting to postgres://admin:SuperSecret123!@db.internal:5432/prod \
               with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig \
               and api_key=my-live-key-999 token=tok_xyz password=hunter2 AKIAIOSFODNN7EXAMPLE";
    let scrubbed = scrub_secrets(raw);

    for leaked in [
        "SuperSecret123!",
        "eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "my-live-key-999",
        "tok_xyz",
        "hunter2",
        "AKIAIOSFODNN7EXAMPLE",
    ] {
        assert!(
            !scrubbed.contains(leaked),
            "secret '{leaked}' leaked in: {scrubbed}"
        );
    }
    assert!(scrubbed.contains("postgres://admin:***REDACTED***@db.internal:5432/prod"));
    assert!(scrubbed.contains("Bearer ***REDACTED***"));
}

#[tokio::test]
async fn degraded_source_status_scrubs_credentials_from_errors() {
    let mut bad_pg = SourceConfig::new("broken_pg", "postgres");
    bad_pg.url = Some("postgres://svc:TopSecretPass99@127.0.0.1:1/nonexistent".to_owned());
    bad_pg.allowed_roles = vec!["admin".to_owned()];

    let registry = UnifiedRegistry::new(ConnectionsFile {
        extensions: Vec::new(),
        sources: vec![bad_pg],
    });
    registry.startup().await;

    let statuses = registry.get_sources_status();
    match statuses.get("broken_pg") {
        Some(SourceStatus::Degraded { error }) => {
            assert!(
                !error.contains("TopSecretPass99"),
                "password leaked into degraded status: {error}"
            );
        }
        other => panic!("expected Degraded status, got {other:?}"),
    }
}

#[tokio::test]
async fn security_regression_end_to_end_mcp_guardrails() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("allowed")).unwrap();
    fs::write(dir.path().join("allowed/ok.txt"), "hello").unwrap();
    fs::write(dir.path().join("outside.txt"), "secret-file").unwrap();

    // Source 1: static schema with restricted column + attribute-based RLS
    let mut db_src = SourceConfig::new("finance", "memory");
    db_src.allowed_roles = vec!["viewer".to_owned()];
    db_src.policies.insert(
        "ledger".to_owned(),
        TablePolicy {
            row_filter_column: Some("region".to_owned()),
            row_filter_claim: Some("region".to_owned()),
            masked_columns: BTreeMap::new(),
        },
    );
    db_src.db_schema = Some(DbConfig {
        database: Some("finance".to_owned()),
        default_schema: Some("public".to_owned()),
        allowed_roles: vec!["viewer".to_owned()],
        objects: vec![DbObjectConfig {
            name: "ledger".to_owned(),
            schema: None,
            r#type: "table".to_owned(),
            description: None,
            allowed_roles: None,
            columns: vec![
                ColumnConfig {
                    name: "id".to_owned(),
                    r#type: "integer".to_owned(),
                    description: None,
                    allowed_roles: None,
                },
                ColumnConfig {
                    name: "region".to_owned(),
                    r#type: "text".to_owned(),
                    description: None,
                    allowed_roles: None,
                },
                ColumnConfig {
                    name: "secret_margin".to_owned(),
                    r#type: "integer".to_owned(),
                    description: None,
                    allowed_roles: Some(vec!["admin".to_owned()]),
                },
            ],
        }],
    });

    // Source 2: confined file share
    let mut fs_src = SourceConfig::new("docs", "files");
    fs_src.allowed_roles = vec!["viewer".to_owned()];
    fs_src.storage = Some(StorageConfig {
        root_uri: dir.path().to_string_lossy().into_owned(),
        region: None,
        endpoint: None,
        access_key_id: None,
        secret_access_key: None,
        allowed_prefixes: vec!["allowed/".to_owned()],
        allow_anonymous: false,
    });

    let registry = Arc::new(UnifiedRegistry::new(ConnectionsFile {
        extensions: Vec::new(),
        sources: vec![db_src.clone(), fs_src],
    }));
    let mem = MemoryConnector::new(db_src)
        .add_json_rows(
            "ledger",
            &[json!({"id": 1, "region": "APAC", "secret_margin": 999})],
        )
        .unwrap();
    registry.register_connector("finance", Arc::new(mem));
    registry.startup().await;

    // Viewer lacks `region` attribute -> RLS must fail closed (0 rows)
    let viewer = UserContext::new("v1", "t1", ["viewer"], BTreeMap::new());
    let server = HyperdMcpServer::new_stdio(Arc::clone(&registry), viewer);
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let handle = tokio::spawn(async move {
        let running = server.serve(server_io).await.unwrap();
        let _ = running.waiting().await;
    });
    let client = ().serve(client_io).await.unwrap();

    // 1. Missing RLS claim -> 0 rows returned (fail closed)
    let mut args = Map::new();
    args.insert("source_id".to_owned(), json!("finance"));
    args.insert("sql".to_owned(), json!("SELECT id FROM ledger"));
    let res = client
        .call_tool(CallToolRequestParams::new("execute_sql").with_arguments(args))
        .await
        .expect("query succeeds with 0 rows");
    let parsed: Value = serde_json::from_str(&extract_text(res)).unwrap();
    assert_eq!(parsed["rows"], json!([]));

    // 2. SELECT * bypass attempts (direct, alias.*, subquery) rejected
    for bad_sql in [
        "SELECT * FROM ledger",
        "SELECT l.* FROM ledger l",
        "SELECT id FROM (SELECT * FROM ledger) sub",
        "SELECT id, secret_margin FROM ledger",
        "SELECT id FROM ledger; DROP TABLE ledger",
        "SELECT * FROM read_parquet('secret.parquet')",
        "SELECT * FROM delta_scan('s3://bucket/table')",
        "SELECT * FROM iceberg_scan('s3://bucket/table')",
    ] {
        let mut a = Map::new();
        a.insert("source_id".to_owned(), json!("finance"));
        a.insert("sql".to_owned(), json!(bad_sql));
        assert!(
            client
                .call_tool(CallToolRequestParams::new("execute_sql").with_arguments(a))
                .await
                .is_err(),
            "expected rejection for: {bad_sql}"
        );
    }

    // 3. Path traversal & out-of-prefix read_file rejected over MCP
    for bad_path in ["../outside.txt", "outside.txt", "/etc/passwd"] {
        let mut a = Map::new();
        a.insert("source_id".to_owned(), json!("docs"));
        a.insert("path".to_owned(), json!(bad_path));
        assert!(
            client
                .call_tool(CallToolRequestParams::new("read_file").with_arguments(a))
                .await
                .is_err(),
            "expected read_file rejection for: {bad_path}"
        );
    }

    // 4. Permitted file inside allowed/ succeeds
    let mut ok_file = Map::new();
    ok_file.insert("source_id".to_owned(), json!("docs"));
    ok_file.insert("path".to_owned(), json!("allowed/ok.txt"));
    let res = client
        .call_tool(CallToolRequestParams::new("read_file").with_arguments(ok_file))
        .await
        .expect("allowed file succeeds");
    let parsed: Value = serde_json::from_str(&extract_text(res)).unwrap();
    assert_eq!(parsed["rows"][0]["content"], "hello");

    client.cancel().await.unwrap();
    handle.abort();
    registry.shutdown().await;
}

fn extract_text(res: CallToolResult) -> String {
    res.content
        .into_iter()
        .filter_map(|c| c.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n")
}
