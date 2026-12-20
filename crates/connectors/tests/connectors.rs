use std::collections::BTreeMap;
use std::fs::{self, File};
use std::sync::Arc;

use datafusion::arrow::array::{Int64Array, StringArray};
use datafusion::arrow::datatypes::{DataType, Field, Schema};
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::parquet::arrow::ArrowWriter;
use hyperd_connectors::rest::RestConnector;
use hyperd_connectors::{SourceConnector, build_connector};
use hyperd_core::auth::UserContext;
use hyperd_core::config::{SourceConfig, StorageConfig, TableLocationConfig, TablePolicy};
use hyperd_engine::EngineConfig;
use serde_json::{Map, json};
use tempfile::TempDir;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn make_user(roles: &[&str], tenant_id: &str) -> UserContext {
    UserContext::new("u1", tenant_id, roles.iter().copied(), BTreeMap::new())
}

#[tokio::test]
async fn file_share_connector_lists_reads_and_queries_csv_json_parquet_with_rls() {
    let dir = TempDir::new().expect("tempdir");
    fs::create_dir_all(dir.path().join("data")).unwrap();

    // CSV file
    fs::write(
        dir.path().join("data/sales.csv"),
        "tenant_id,region,amount,margin\nt1,APAC,100,25%\nt2,EMEA,500,40%\n",
    )
    .unwrap();

    // JSON file
    fs::write(
        dir.path().join("data/notes.json"),
        r#"[{"id":1,"text":"hello"},{"id":2,"text":"world"}]"#,
    )
    .unwrap();

    // Parquet file
    let pq_path = dir.path().join("data/items.parquet");
    let schema = Arc::new(Schema::new(vec![
        Field::new("sku", DataType::Utf8, false),
        Field::new("qty", DataType::Int64, false),
    ]));
    let batch = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![
            Arc::new(StringArray::from(vec!["A", "B"])),
            Arc::new(Int64Array::from(vec![4, 6])),
        ],
    )
    .unwrap();
    let mut writer = ArrowWriter::try_new(File::create(&pq_path).unwrap(), schema, None).unwrap();
    writer.write(&batch).unwrap();
    writer.close().unwrap();

    let mut src = SourceConfig::new("corp_share", "share");
    src.allowed_roles = vec!["viewer".to_owned()];
    src.storage = Some(StorageConfig {
        root_uri: dir.path().to_string_lossy().into_owned(),
        region: None,
        endpoint: None,
        access_key_id: None,
        secret_access_key: None,
        allowed_prefixes: vec!["data/".to_owned()],
        allow_anonymous: false,
    });
    src.tables.insert(
        "sales".to_owned(),
        TableLocationConfig {
            location: "data/sales.csv".to_owned(),
            format: None,
            partitioning: None,
        },
    );
    src.tables.insert(
        "notes".to_owned(),
        TableLocationConfig {
            location: "data/notes.json".to_owned(),
            format: None,
            partitioning: None,
        },
    );
    src.tables.insert(
        "items".to_owned(),
        TableLocationConfig {
            location: "data/items.parquet".to_owned(),
            format: None,
            partitioning: None,
        },
    );
    src.policies.insert(
        "sales".to_owned(),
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
    let probe = conn.probe().await.expect("probe");
    assert_eq!(probe.tools.len(), 3);
    assert_eq!(conn.table_providers().len(), 3);

    let viewer = make_user(&["viewer"], "t1");

    // list_files
    let listed = conn
        .call_tool("list_files", &Map::new(), &viewer)
        .await
        .expect("list_files");
    assert_eq!(listed.total_rows, 3);

    // read_file
    let mut read_args = Map::new();
    read_args.insert("path".to_owned(), json!("data/notes.json"));
    let file_res = conn
        .call_tool("read_file", &read_args, &viewer)
        .await
        .expect("read_file");
    assert_eq!(file_res.rows[0]["encoding"], "utf-8");
    assert!(
        file_res.rows[0]["content"]
            .as_str()
            .unwrap()
            .contains("hello")
    );

    // Path traversal blocked
    let mut bad_read = Map::new();
    bad_read.insert("path".to_owned(), json!("../outside.txt"));
    assert!(
        conn.call_tool("read_file", &bad_read, &viewer)
            .await
            .is_err()
    );

    // execute_sql on CSV enforces RLS (t1 only) + masking (margin redacted)
    let mut sql_args = Map::new();
    sql_args.insert(
        "sql".to_owned(),
        json!("SELECT region, amount, margin FROM sales"),
    );
    let sales = conn
        .call_tool("execute_sql", &sql_args, &viewer)
        .await
        .expect("sales query");
    assert_eq!(
        sales.rows,
        vec![json!({"region": "APAC", "amount": 100, "margin": "***REDACTED***"})]
    );

    // execute_sql on Parquet
    let mut pq_args = Map::new();
    pq_args.insert(
        "sql".to_owned(),
        json!("SELECT SUM(qty) AS total FROM items"),
    );
    let items = conn
        .call_tool("execute_sql", &pq_args, &viewer)
        .await
        .expect("parquet query");
    assert_eq!(items.rows, vec![json!({"total": 10})]);
}

#[tokio::test]
async fn rest_connector_fetches_and_applies_rls_and_masking() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/invoices"))
        .and(query_param("status", "open"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [
                {"id": 1, "tenant_id": "t1", "amount": 250, "tax_id": "111-11"},
                {"id": 2, "tenant_id": "t2", "amount": 900, "tax_id": "222-22"}
            ]
        })))
        .mount(&server)
        .await;

    let mut src = SourceConfig::new("billing_api", "rest");
    src.base_url = Some(server.uri());
    src.endpoint = Some("/v1/invoices".to_owned());
    src.allowed_roles = vec!["finance".to_owned()];
    src.policies.insert(
        "fetch".to_owned(),
        TablePolicy {
            row_filter_column: Some("tenant_id".to_owned()),
            row_filter_claim: Some("tenant_id".to_owned()),
            masked_columns: BTreeMap::from([("finance".to_owned(), vec!["tax_id".to_owned()])]),
        },
    );

    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let conn = RestConnector::with_client(src, client, EngineConfig::default());
    let probe = conn.probe().await.expect("probe");
    assert_eq!(probe.tools[0].name, "billing_api__fetch");

    let user = make_user(&["finance"], "t1");
    let mut args = Map::new();
    args.insert("params".to_owned(), json!({"status": "open"}));
    let res = conn.call_tool("fetch", &args, &user).await.expect("fetch");
    assert_eq!(
        res.rows,
        vec![json!({"id": 1, "tenant_id": "t1", "amount": 250, "tax_id": "***REDACTED***"})]
    );
}

#[tokio::test]
async fn sqlite_connector_discovers_schema_and_executes_governed_sql() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("test.db");
    File::create(&db_path).expect("create db file");
    let dsn = format!("sqlite://{}", db_path.to_string_lossy().replace('\\', "/"));

    // Seed SQLite DB directly via sqlx
    let pool = sqlx::SqlitePool::connect(&dsn).await.expect("seed connect");
    sqlx::query(
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, tenant_id TEXT, amount INTEGER, secret TEXT)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO orders VALUES (1, 't1', 120, 's1'), (2, 't2', 340, 's2')")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let mut src = SourceConfig::new("local_sql", "sqlite");
    src.url = Some(dsn);
    src.allowed_roles = vec!["viewer".to_owned()];
    src.policies.insert(
        "orders".to_owned(),
        TablePolicy {
            row_filter_column: Some("tenant_id".to_owned()),
            row_filter_claim: Some("tenant_id".to_owned()),
            masked_columns: BTreeMap::from([("viewer".to_owned(), vec!["secret".to_owned()])]),
        },
    );

    let conn = build_connector(&src, EngineConfig::default())
        .await
        .expect("build")
        .expect("some");
    let probe = conn.probe().await.expect("probe");
    assert!(probe.cached_schema.as_ref().is_some_and(|s| s.len() == 1));
    assert_eq!(probe.cached_schema.unwrap()[0]["name"], "orders");

    let viewer = make_user(&["viewer"], "t1");
    let mut args = Map::new();
    args.insert(
        "sql".to_owned(),
        json!("SELECT id, tenant_id, amount, secret FROM orders ORDER BY id"),
    );
    let res = conn
        .call_tool("execute_sql", &args, &viewer)
        .await
        .expect("execute_sql");
    assert_eq!(
        res.rows,
        vec![json!({"id": 1, "tenant_id": "t1", "amount": 120, "secret": "***REDACTED***"})]
    );

    conn.close().await.expect("close");
}
