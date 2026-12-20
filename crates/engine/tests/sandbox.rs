use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::sync::Arc;

use datafusion::arrow::array::{Int64Array, StringArray};
use datafusion::arrow::datatypes::{DataType, Field, Schema};
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::parquet::arrow::ArrowWriter;
use hyperd_core::auth::UserContext;
use hyperd_core::config::TablePolicy;
use hyperd_core::policy::PolicyError;
use hyperd_engine::{EngineConfig, EngineError, GovernedEngine};
use serde_json::json;
use tempfile::TempDir;

fn user(roles: &[&str], user_id: &str, tenant_id: &str, attrs: &[(&str, &str)]) -> UserContext {
    let roles_vec: Vec<&str> = if roles.is_empty() {
        vec!["admin"]
    } else {
        roles.to_vec()
    };
    let map: BTreeMap<String, String> = attrs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    UserContext::new(user_id, tenant_id, roles_vec, map)
}

#[tokio::test]
async fn vectorized_arrow_coercion_preserves_leading_zeros_and_casts_numerics() {
    let mut engine =
        GovernedEngine::new(user(&[], "u1", "t1", &[]), EngineConfig::default()).expect("engine");

    let rows = vec![
        json!({"id": "007", "year": "2020", "score": "8.5", "mixed": "10", "label": "A"}),
        json!({"id": "008", "year": " 2021 ", "score": "9.0", "mixed": "n/a", "label": "B"}),
        json!({"id": "009", "year": null, "score": "7", "mixed": null, "label": "C"}),
    ];
    engine
        .register_json_rows("metrics", &rows, None, None)
        .expect("register metrics");

    let batches = engine
        .execute_arrow("SELECT id, year, score, mixed, label FROM metrics")
        .await
        .expect("select all");
    let schema = batches[0].schema();
    assert_eq!(
        schema.field_with_name("id").unwrap().data_type(),
        &DataType::Utf8
    );
    assert_eq!(
        schema.field_with_name("year").unwrap().data_type(),
        &DataType::Int64
    );
    assert_eq!(
        schema.field_with_name("score").unwrap().data_type(),
        &DataType::Float64
    );
    assert_eq!(
        schema.field_with_name("mixed").unwrap().data_type(),
        &DataType::Utf8
    );
    assert_eq!(
        schema.field_with_name("label").unwrap().data_type(),
        &DataType::Utf8
    );

    let res = engine
        .execute_json("SELECT SUM(year) AS sum_y, AVG(score) AS avg_s FROM metrics")
        .await
        .expect("aggregate");
    assert_eq!(res.rows[0]["sum_y"], json!(4041));
    let avg_s = res.rows[0]["avg_s"].as_f64().expect("float avg_s");
    assert!((avg_s - 8.166_666_666_7).abs() < 1e-6);
}

#[tokio::test]
async fn direct_arrow_ndjson_and_parquet_ingestion() {
    let dir = TempDir::new().expect("tempdir");
    let mut engine =
        GovernedEngine::new(user(&[], "u1", "t1", &[]), EngineConfig::default()).expect("engine");

    // 1. Direct Arrow RecordBatch with string numerics
    let schema = Arc::new(Schema::new(vec![
        Field::new("k", DataType::Utf8, false),
        Field::new("v", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema,
        vec![
            Arc::new(StringArray::from(vec!["x", "y"])),
            Arc::new(StringArray::from(vec!["10", "20"])),
        ],
    )
    .expect("batch");
    engine
        .register_batches("from_arrow", vec![batch], None, None)
        .expect("register arrow");
    let res = engine
        .execute_json("SELECT SUM(v) AS s FROM from_arrow")
        .await
        .expect("sum arrow");
    assert_eq!(res.rows, vec![json!({"s": 30})]);

    // 2. NDJSON bytes
    let ndjson = b"{\"k\":\"m\",\"v\":\"100\"}\n{\"k\":\"n\",\"v\":\"250\"}\n";
    engine
        .register_ndjson_bytes("from_bytes", ndjson, None, None)
        .expect("register ndjson");
    let res = engine
        .execute_json("SELECT SUM(v) AS s FROM from_bytes")
        .await
        .expect("sum ndjson");
    assert_eq!(res.rows, vec![json!({"s": 350})]);

    // 3. Parquet file via trusted engine API
    let pq_path = dir.path().join("sample.parquet");
    let pq_schema = Arc::new(Schema::new(vec![
        Field::new("cat", DataType::Utf8, false),
        Field::new("qty", DataType::Int64, false),
    ]));
    let pq_batch = RecordBatch::try_new(
        Arc::clone(&pq_schema),
        vec![
            Arc::new(StringArray::from(vec!["A", "B"])),
            Arc::new(Int64Array::from(vec![3, 7])),
        ],
    )
    .expect("pq batch");
    let file = File::create(&pq_path).expect("create pq");
    let mut writer = ArrowWriter::try_new(file, pq_schema, None).expect("writer");
    writer.write(&pq_batch).expect("write");
    writer.close().expect("close");

    engine
        .register_parquet_file("from_pq", &pq_path, None, None)
        .expect("register parquet");
    let arrow_out = engine
        .execute_arrow("SELECT cat, qty FROM from_pq ORDER BY cat")
        .await
        .expect("query parquet");
    let total_rows: usize = arrow_out.iter().map(RecordBatch::num_rows).sum();
    assert_eq!(total_rows, 2);
}

#[tokio::test]
async fn row_level_security_by_tenant_attribute_and_missing_claim() {
    let rows = vec![
        json!({"tenant_id": "t1", "region": "APAC", "amount": 100}),
        json!({"tenant_id": "t1", "region": "EMEA", "amount": 200}),
        json!({"tenant_id": "t2", "region": "APAC", "amount": 300}),
    ];

    // Filter by tenant_id
    let tenant_policy = TablePolicy {
        row_filter_column: Some("tenant_id".to_owned()),
        row_filter_claim: Some("tenant_id".to_owned()),
        masked_columns: BTreeMap::new(),
    };
    let mut eng =
        GovernedEngine::new(user(&[], "u1", "t1", &[]), EngineConfig::default()).expect("engine");
    eng.register_json_rows("orders", &rows, Some(&tenant_policy), None)
        .expect("register");
    let res = eng
        .execute_json("SELECT amount FROM orders ORDER BY amount")
        .await
        .expect("query");
    assert_eq!(
        res.rows,
        vec![json!({"amount": 100}), json!({"amount": 200})]
    );

    // Filter by custom attribute claim
    let region_policy = TablePolicy {
        row_filter_column: Some("region".to_owned()),
        row_filter_claim: Some("region".to_owned()),
        masked_columns: BTreeMap::new(),
    };
    let mut eng = GovernedEngine::new(
        user(&[], "u1", "t1", &[("region", "EMEA")]),
        EngineConfig::default(),
    )
    .expect("engine");
    eng.register_json_rows("orders", &rows, Some(&region_policy), None)
        .expect("register");
    let res = eng
        .execute_json("SELECT amount FROM orders")
        .await
        .expect("query");
    assert_eq!(res.rows, vec![json!({"amount": 200})]);

    // Missing claim fails closed (0 rows)
    let mut eng =
        GovernedEngine::new(user(&[], "u1", "t1", &[]), EngineConfig::default()).expect("engine");
    eng.register_json_rows("orders", &rows, Some(&region_policy), None)
        .expect("register");
    let res = eng
        .execute_json("SELECT amount FROM orders")
        .await
        .expect("query");
    assert!(res.rows.is_empty());
}

#[tokio::test]
async fn column_masking_multi_role_and_custom_redaction() {
    let rows = vec![json!({"id": 1, "account": "ACCT-1234", "tax_id": "999-99"})];
    let mut masked = BTreeMap::new();
    masked.insert(
        "viewer".to_owned(),
        vec!["account".to_owned(), "tax_id".to_owned()],
    );
    masked.insert("finance_analyst".to_owned(), vec!["tax_id".to_owned()]);
    masked.insert("admin".to_owned(), vec![]);
    let policy = TablePolicy {
        row_filter_column: None,
        row_filter_claim: None,
        masked_columns: masked,
    };

    // Single restricted role
    let mut eng = GovernedEngine::new(user(&["viewer"], "u1", "t1", &[]), EngineConfig::default())
        .expect("engine");
    eng.register_json_rows("accounts", &rows, Some(&policy), None)
        .expect("register");
    let res = eng
        .execute_json("SELECT id, account, tax_id FROM accounts")
        .await
        .expect("query");
    assert_eq!(
        res.rows,
        vec![json!({"id": 1, "account": "***REDACTED***", "tax_id": "***REDACTED***"})]
    );

    // Multi-role: most permissive intersection wins (only tax_id masked)
    let mut eng = GovernedEngine::new(
        user(&["viewer", "finance_analyst"], "u1", "t1", &[]),
        EngineConfig::default(),
    )
    .expect("engine");
    eng.register_json_rows("accounts", &rows, Some(&policy), None)
        .expect("register");
    let res = eng
        .execute_json("SELECT id, account, tax_id FROM accounts")
        .await
        .expect("query");
    assert_eq!(
        res.rows,
        vec![json!({"id": 1, "account": "ACCT-1234", "tax_id": "***REDACTED***"})]
    );

    // Custom redaction marker containing single quote
    let cfg = EngineConfig {
        redaction_value: "N/A'MASKED".to_owned(),
        ..EngineConfig::default()
    };
    let mut eng = GovernedEngine::new(user(&["viewer"], "u1", "t1", &[]), cfg).expect("engine");
    eng.register_json_rows("accounts", &rows, Some(&policy), None)
        .expect("register");
    let res = eng
        .execute_json("SELECT account FROM accounts")
        .await
        .expect("query");
    assert_eq!(res.rows, vec![json!({"account": "N/A'MASKED"})]);
}

#[tokio::test]
async fn blocks_forbidden_ddl_dml_and_external_table_functions() {
    let mut eng =
        GovernedEngine::new(user(&[], "u1", "t1", &[]), EngineConfig::default()).expect("engine");
    eng.register_json_rows("metrics", &[json!({"v": 1})], None, None)
        .expect("register");

    for sql in [
        "DROP TABLE metrics",
        "COPY metrics TO '/tmp/out.csv'",
        "INSERT INTO metrics VALUES (1)",
        "UPDATE metrics SET v = 2",
        "DELETE FROM metrics",
    ] {
        assert!(
            matches!(
                eng.validate_sql(sql),
                Err(EngineError::Policy(PolicyError::NotReadOnly(_)))
            ),
            "expected NotReadOnly for: {sql}"
        );
    }

    for sql in [
        "SELECT * FROM read_csv('secret.csv')",
        "SELECT * FROM read_parquet('secret.parquet')",
        "SELECT * FROM sqlite_scan('secret.db', 'users')",
        "SELECT * FROM delta_scan('s3://bucket/table')",
    ] {
        assert!(
            matches!(
                eng.validate_sql(sql),
                Err(EngineError::Policy(PolicyError::ForbiddenFunction(_)))
            ),
            "expected ForbiddenFunction for: {sql}"
        );
    }
}

#[tokio::test]
async fn allows_ctes_and_rejects_unknown_datasets() {
    let mut eng =
        GovernedEngine::new(user(&[], "u1", "t1", &[]), EngineConfig::default()).expect("engine");
    eng.register_json_rows(
        "sales",
        &[json!({"region": "US", "amount": 50})],
        None,
        None,
    )
    .expect("register");

    let res = eng
        .execute_json(
            "WITH cte AS (SELECT region, amount FROM sales) SELECT region, amount FROM cte",
        )
        .await
        .expect("cte query");
    assert_eq!(res.rows, vec![json!({"region": "US", "amount": 50})]);

    let err = eng
        .execute_json("SELECT * FROM secret_table")
        .await
        .expect_err("unknown dataset");
    assert!(matches!(err, EngineError::UnknownDataset(ref name) if name == "secret_table"));
}

#[tokio::test]
async fn supports_concurrent_timed_queries_and_column_projection_and_truncation() {
    let cfg = EngineConfig {
        max_result_rows: 1,
        ..EngineConfig::default()
    };
    let mut eng = GovernedEngine::new(user(&[], "u1", "t1", &[]), cfg).expect("engine");
    let allowed = BTreeSet::from(["type".to_owned(), "cnt".to_owned()]);
    eng.register_json_rows(
        "ott",
        &[
            json!({"type": "Movie", "cnt": 120, "secret_cost": 999}),
            json!({"type": "TV Show", "cnt": 80, "secret_cost": 555}),
        ],
        None,
        Some(&allowed),
    )
    .expect("register");

    let (r1, r2, r3) = tokio::join!(
        eng.execute_json("SELECT type, cnt FROM ott ORDER BY type"),
        eng.execute_json("SELECT SUM(cnt) AS total FROM ott"),
        eng.execute_arrow("SELECT * FROM ott"),
    );

    let r1 = r1.expect("r1");
    assert_eq!(r1.rows.len(), 1);
    assert_eq!(r1.total_rows, 2);
    assert!(r1.truncated);

    let r2 = r2.expect("r2");
    assert_eq!(r2.rows, vec![json!({"total": 200})]);

    let r3 = r3.expect("r3");
    assert_eq!(r3[0].schema().fields().len(), 2); // secret_cost projected out!
    assert!(r3[0].schema().field_with_name("secret_cost").is_err());
}

#[tokio::test]
async fn governed_provider_skips_masked_columns_and_pushes_native_rls_and_limit() {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use datafusion::catalog::Session;
    use datafusion::common::Result as DfResult;
    use datafusion::datasource::{MemTable, TableProvider, TableType};
    use datafusion::logical_expr::{Expr, TableProviderFilterPushDown};
    use datafusion::physical_plan::ExecutionPlan;
    use futures::TryStreamExt;

    #[derive(Debug)]
    struct SpyProvider {
        inner: MemTable,
        last_projection: Arc<Mutex<Option<Vec<usize>>>>,
        last_filters: Arc<Mutex<Vec<String>>>,
        last_limit: Arc<Mutex<Option<usize>>>,
    }

    #[async_trait]
    impl TableProvider for SpyProvider {
        fn schema(&self) -> datafusion::arrow::datatypes::SchemaRef {
            self.inner.schema()
        }

        fn table_type(&self) -> TableType {
            TableType::Base
        }

        fn supports_filters_pushdown(
            &self,
            filters: &[&Expr],
        ) -> DfResult<Vec<TableProviderFilterPushDown>> {
            Ok(vec![TableProviderFilterPushDown::Exact; filters.len()])
        }

        async fn scan(
            &self,
            state: &dyn Session,
            projection: Option<&[usize]>,
            filters: &[Expr],
            limit: Option<usize>,
        ) -> DfResult<Arc<dyn ExecutionPlan>> {
            *self.last_projection.lock().unwrap() = projection.map(|p| p.to_vec());
            *self.last_filters.lock().unwrap() = filters.iter().map(ToString::to_string).collect();
            *self.last_limit.lock().unwrap() = limit;
            self.inner.scan(state, projection, filters, limit).await
        }
    }

    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("tenant_num", DataType::Int64, false),
        Field::new("secret_note", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![
            Arc::new(Int64Array::from(vec![1, 2])),
            Arc::new(Int64Array::from(vec![42, 42])),
            Arc::new(StringArray::from(vec!["top-secret-a", "top-secret-b"])),
        ],
    )
    .expect("batch");
    let mem = MemTable::try_new(schema, vec![vec![batch]]).expect("mem");

    let last_projection = Arc::new(Mutex::new(None));
    let last_filters = Arc::new(Mutex::new(Vec::new()));
    let last_limit = Arc::new(Mutex::new(None));
    let spy = Arc::new(SpyProvider {
        inner: mem,
        last_projection: Arc::clone(&last_projection),
        last_filters: Arc::clone(&last_filters),
        last_limit: Arc::clone(&last_limit),
    });

    let policy = TablePolicy {
        row_filter_column: Some("tenant_num".to_owned()),
        row_filter_claim: Some("tenant_num".to_owned()),
        masked_columns: BTreeMap::from([("viewer".to_owned(), vec!["secret_note".to_owned()])]),
    };
    let viewer = user(&["viewer"], "u1", "t1", &[("tenant_num", "42")]);
    let mut eng = GovernedEngine::new(viewer, EngineConfig::default()).expect("engine");
    eng.register_provider("docs", spy, Some(&policy), None)
        .expect("register");

    let res = eng
        .execute_json("SELECT id, secret_note FROM docs LIMIT 1")
        .await
        .expect("query");
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0]["secret_note"], json!("***REDACTED***"));

    // Column index 2 (`secret_note`) must NOT be requested from the inner provider!
    let proj = last_projection.lock().unwrap().clone().expect("projection");
    assert!(
        !proj.contains(&2),
        "masked column index 2 should be skipped, got {proj:?}"
    );
    // Native Int64 RLS predicate must NOT wrap column in CAST(... AS Utf8).
    let filters = last_filters.lock().unwrap().clone();
    assert!(
        filters
            .iter()
            .any(|f| f.contains("tenant_num = Int64(42)") && !f.contains("CAST")),
        "expected native Int64 RLS pushdown, got {filters:?}"
    );
    // Limit must be pushed down because inner reported Exact pushdown.
    assert_eq!(*last_limit.lock().unwrap(), Some(1));

    // Verify columnar conversion & zero-copy execute_stream()
    let col = res.to_columnar();
    assert_eq!(col.columns.len(), 2);
    assert_eq!(col.rows.len(), 1);

    let stream = eng
        .execute_stream("SELECT id FROM docs")
        .await
        .expect("stream");
    let streamed_batches: Vec<RecordBatch> = stream.try_collect().await.expect("collect stream");
    let streamed_rows: usize = streamed_batches.iter().map(RecordBatch::num_rows).sum();
    assert_eq!(streamed_rows, 2);
}
