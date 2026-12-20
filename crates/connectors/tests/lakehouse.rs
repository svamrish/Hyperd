#![cfg(feature = "lakehouse")]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::Path;
use std::sync::Arc;

use datafusion::arrow::array::{Int64Array, StringArray};
use datafusion::arrow::datatypes::{DataType, Field, Schema};
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::parquet::arrow::ArrowWriter;
use hyperd_connectors::{ExtensionRegistry, build_connector, build_connector_with_extensions};
use hyperd_core::auth::UserContext;
use hyperd_core::config::{SourceConfig, StorageConfig, TableLocationConfig, TablePolicy};
use hyperd_engine::EngineConfig;
use serde_json::{Map, json};
use tempfile::TempDir;

fn make_user(roles: &[&str], tenant_id: &str) -> UserContext {
    UserContext::new("u1", tenant_id, roles.iter().copied(), BTreeMap::new())
}

fn write_parquet(
    path: &Path,
    ids: Vec<i64>,
    tenants: Vec<&str>,
    amounts: Vec<i64>,
    margins: Vec<&str>,
) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("tenant_id", DataType::Utf8, false),
        Field::new("amount", DataType::Int64, false),
        Field::new("margin", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![
            Arc::new(Int64Array::from(ids)),
            Arc::new(StringArray::from(tenants)),
            Arc::new(Int64Array::from(amounts)),
            Arc::new(StringArray::from(margins)),
        ],
    )
    .unwrap();
    let mut writer = ArrowWriter::try_new(File::create(path).unwrap(), schema, None).unwrap();
    writer.write(&batch).unwrap();
    writer.close().unwrap();
}

#[tokio::test]
async fn hive_partitioned_parquet_directory_with_rls_and_masking() {
    let dir = TempDir::new().unwrap();
    write_parquet(
        &dir.path().join("orders/region=APAC/part-0.parquet"),
        vec![1, 2],
        vec!["t1", "t2"],
        vec![100, 900],
        vec!["20%", "50%"],
    );
    write_parquet(
        &dir.path().join("orders/region=EMEA/part-0.parquet"),
        vec![3],
        vec!["t1"],
        vec![250],
        vec!["30%"],
    );

    let mut src = SourceConfig::new("lake_pq", "parquet");
    src.allowed_roles = vec!["viewer".to_owned()];
    src.storage = Some(StorageConfig {
        root_uri: dir.path().to_string_lossy().into_owned(),
        region: None,
        endpoint: None,
        access_key_id: None,
        secret_access_key: None,
        allowed_prefixes: vec![],
        allow_anonymous: false,
    });
    src.tables.insert(
        "orders".to_owned(),
        TableLocationConfig {
            location: "orders".to_owned(),
            format: Some("parquet".to_owned()),
            partitioning: Some("hive".to_owned()),
        },
    );
    src.policies.insert(
        "orders".to_owned(),
        TablePolicy {
            row_filter_column: Some("tenant_id".to_owned()),
            row_filter_claim: Some("tenant_id".to_owned()),
            masked_columns: BTreeMap::from([("viewer".to_owned(), vec!["margin".to_owned()])]),
        },
    );

    let conn = build_connector(&src, EngineConfig::default())
        .await
        .expect("build")
        .expect("some");
    let viewer = make_user(&["viewer"], "t1");

    let mut args = Map::new();
    args.insert(
        "sql".to_owned(),
        json!("SELECT region, SUM(amount) AS total, MIN(margin) AS m FROM orders GROUP BY region ORDER BY region"),
    );
    let res = conn
        .call_tool("execute_sql", &args, &viewer)
        .await
        .expect("query");
    assert_eq!(
        res.rows,
        vec![
            json!({"region": "APAC", "total": 100, "m": "***REDACTED***"}),
            json!({"region": "EMEA", "total": 250, "m": "***REDACTED***"}),
        ]
    );
}

#[tokio::test]
async fn delta_lake_connector_time_travel_role_gating_rls_and_snapshot_key() {
    let dir = TempDir::new().unwrap();
    let table_root = dir.path().join("events");
    let log_dir = table_root.join("_delta_log");
    fs::create_dir_all(&log_dir).unwrap();

    // v0: part-000.parquet (t1 amount=100, t2 amount=500)
    write_parquet(
        &table_root.join("part-000.parquet"),
        vec![1, 2],
        vec!["t1", "t2"],
        vec![100, 500],
        vec!["15%", "40%"],
    );
    fs::write(
        log_dir.join("00000000000000000000.json"),
        concat!(
            r#"{"commitInfo":{"timestamp":1700000000000,"operation":"WRITE"}}"#,
            "\n",
            r#"{"add":{"path":"part-000.parquet","size":1000,"modificationTime":1700000000000}}"#,
            "\n"
        ),
    )
    .unwrap();

    // v1: removes part-000.parquet, adds part-001.parquet (t1 amount=300)
    write_parquet(
        &table_root.join("part-001.parquet"),
        vec![1],
        vec!["t1"],
        vec![300],
        vec!["25%"],
    );
    fs::write(
        log_dir.join("00000000000000000001.json"),
        concat!(
            r#"{"commitInfo":{"timestamp":1700000060000,"operation":"UPDATE"}}"#,
            "\n",
            r#"{"remove":{"path":"part-000.parquet"}}"#,
            "\n",
            r#"{"add":{"path":"part-001.parquet","size":1000,"modificationTime":1700000060000}}"#,
            "\n"
        ),
    )
    .unwrap();

    let mut src = SourceConfig::new("events_delta", "delta");
    src.allowed_roles = vec!["admin".to_owned(), "viewer".to_owned()];
    src.allow_time_travel_roles = vec!["admin".to_owned()];
    src.storage = Some(StorageConfig {
        root_uri: dir.path().to_string_lossy().into_owned(),
        region: None,
        endpoint: None,
        access_key_id: None,
        secret_access_key: None,
        allowed_prefixes: vec![],
        allow_anonymous: false,
    });
    src.tables.insert(
        "events".to_owned(),
        TableLocationConfig {
            location: "events".to_owned(),
            format: None,
            partitioning: None,
        },
    );
    src.policies.insert(
        "events".to_owned(),
        TablePolicy {
            row_filter_column: Some("tenant_id".to_owned()),
            row_filter_claim: Some("tenant_id".to_owned()),
            masked_columns: BTreeMap::from([("viewer".to_owned(), vec!["margin".to_owned()])]),
        },
    );

    // Without the lakehouse extension activated, delta sources must be rejected cleanly.
    assert!(
        build_connector(&src, EngineConfig::default())
            .await
            .is_err()
    );

    let mut exts = ExtensionRegistry::new();
    exts.enable_by_name("lakehouse").expect("enable lakehouse");
    let conn = build_connector_with_extensions(&src, EngineConfig::default(), &exts)
        .await
        .expect("build")
        .expect("some");
    assert_eq!(conn.snapshot_key().await.as_deref(), Some("events:v1"));

    let admin = make_user(&["admin"], "t1");
    let viewer = make_user(&["viewer"], "t1");

    // Latest version (v1) query for viewer applies RLS + masking
    let mut args = Map::new();
    args.insert(
        "sql".to_owned(),
        json!("SELECT id, amount, margin FROM events"),
    );
    let latest = conn
        .call_tool("execute_sql", &args, &viewer)
        .await
        .expect("latest");
    assert_eq!(
        latest.rows,
        vec![json!({"id": 1, "amount": 300, "margin": "***REDACTED***"})]
    );

    // Viewer cannot time travel or list snapshots
    let mut tt_args = args.clone();
    tt_args.insert("version".to_owned(), json!(0));
    assert!(
        conn.call_tool("execute_sql", &tt_args, &viewer)
            .await
            .is_err()
    );
    assert!(
        conn.call_tool("list_snapshots", &Map::new(), &viewer)
            .await
            .is_err()
    );

    // Admin can list snapshots and time travel to v0 (still enforces RLS for t1!)
    let snaps = conn
        .call_tool("list_snapshots", &Map::new(), &admin)
        .await
        .expect("list_snapshots");
    assert_eq!(snaps.total_rows, 2);
    assert_eq!(snaps.rows[0]["snapshot_id"], 0);
    assert_eq!(snaps.rows[1]["snapshot_id"], 1);

    let v0 = conn
        .call_tool("execute_sql", &tt_args, &admin)
        .await
        .expect("v0");
    assert_eq!(
        v0.rows,
        vec![json!({"id": 1, "amount": 100, "margin": "15%"})]
    );

    // Commit v2 on disk -> snapshot_key advances immediately!
    write_parquet(
        &table_root.join("part-002.parquet"),
        vec![1],
        vec!["t1"],
        vec![777],
        vec!["35%"],
    );
    fs::write(
        log_dir.join("00000000000000000002.json"),
        concat!(
            r#"{"commitInfo":{"timestamp":1700000120000,"operation":"UPDATE"}}"#,
            "\n",
            r#"{"remove":{"path":"part-001.parquet"}}"#,
            "\n",
            r#"{"add":{"path":"part-002.parquet","size":1000,"modificationTime":1700000120000}}"#,
            "\n"
        ),
    )
    .unwrap();
    assert_eq!(conn.snapshot_key().await.as_deref(), Some("events:v2"));
    let v2 = conn
        .call_tool("execute_sql", &args, &admin)
        .await
        .expect("v2");
    assert_eq!(
        v2.rows,
        vec![json!({"id": 1, "amount": 777, "margin": "35%"})]
    );
}

#[tokio::test]
async fn iceberg_connector_snapshots_time_travel_and_rls() {
    let dir = TempDir::new().unwrap();
    let table_root = dir.path().join("revenue");
    fs::create_dir_all(table_root.join("metadata")).unwrap();
    fs::create_dir_all(table_root.join("data")).unwrap();

    write_parquet(
        &table_root.join("data/snap1.parquet"),
        vec![1, 2],
        vec!["t1", "t2"],
        vec![400, 800],
        vec!["10%", "20%"],
    );
    write_parquet(
        &table_root.join("data/snap2.parquet"),
        vec![1],
        vec!["t1"],
        vec![950],
        vec!["22%"],
    );

    fs::write(
        table_root.join("metadata/v2.metadata.json"),
        json!({
            "format-version": 2,
            "current-snapshot-id": 2002,
            "snapshots": [
                {
                    "snapshot-id": 1001,
                    "timestamp-ms": 1700000000000i64,
                    "summary": { "operation": "append", "data-files": "data/snap1.parquet" }
                },
                {
                    "snapshot-id": 2002,
                    "timestamp-ms": 1700000090000i64,
                    "summary": { "operation": "overwrite", "data-files": "data/snap2.parquet" }
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let mut src = SourceConfig::new("warehouse_iceberg", "iceberg");
    src.allowed_roles = vec!["auditor".to_owned(), "viewer".to_owned()];
    src.allow_time_travel_roles = vec!["auditor".to_owned()];
    src.storage = Some(StorageConfig {
        root_uri: dir.path().to_string_lossy().into_owned(),
        region: None,
        endpoint: None,
        access_key_id: None,
        secret_access_key: None,
        allowed_prefixes: vec![],
        allow_anonymous: false,
    });
    src.tables.insert(
        "revenue".to_owned(),
        TableLocationConfig {
            location: "revenue".to_owned(),
            format: None,
            partitioning: None,
        },
    );
    src.policies.insert(
        "revenue".to_owned(),
        TablePolicy {
            row_filter_column: Some("tenant_id".to_owned()),
            row_filter_claim: Some("tenant_id".to_owned()),
            masked_columns: BTreeMap::from([("viewer".to_owned(), vec!["margin".to_owned()])]),
        },
    );

    // Without the lakehouse extension activated, iceberg sources must be rejected cleanly.
    assert!(
        build_connector(&src, EngineConfig::default())
            .await
            .is_err()
    );

    let mut exts = ExtensionRegistry::new();
    exts.enable_by_name("lakehouse").expect("enable lakehouse");
    let conn = build_connector_with_extensions(&src, EngineConfig::default(), &exts)
        .await
        .expect("build")
        .expect("some");
    assert_eq!(conn.snapshot_key().await.as_deref(), Some("revenue:s2002"));

    let auditor = make_user(&["auditor"], "t1");
    let viewer = make_user(&["viewer"], "t1");

    // Latest snapshot (2002) for viewer
    let mut args = Map::new();
    args.insert(
        "sql".to_owned(),
        json!("SELECT id, amount, margin FROM revenue"),
    );
    let cur = conn
        .call_tool("execute_sql", &args, &viewer)
        .await
        .expect("cur");
    assert_eq!(
        cur.rows,
        vec![json!({"id": 1, "amount": 950, "margin": "***REDACTED***"})]
    );

    // Auditor time-travels to snapshot 1001
    let mut tt_args = args.clone();
    tt_args.insert("snapshot_id".to_owned(), json!(1001));
    let old = conn
        .call_tool("execute_sql", &tt_args, &auditor)
        .await
        .expect("old");
    assert_eq!(
        old.rows,
        vec![json!({"id": 1, "amount": 400, "margin": "10%"})]
    );

    // Viewer blocked from time travel
    assert!(
        conn.call_tool("execute_sql", &tt_args, &viewer)
            .await
            .is_err()
    );
}
