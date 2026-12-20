use std::collections::{BTreeMap, BTreeSet};

use hyperd_core::auth::UserContext;
use hyperd_core::config::{ColumnConfig, DbConfig, DbObjectConfig, SourceConfig, TablePolicy};
use hyperd_core::policy::{
    PolicyError, RowFilter, build_user_schema, can_access_source, can_call_tool,
    disallowed_columns_for_query, extract_referenced_objects, filter_schema_objects,
    is_tool_exposed, resolve_masked_columns, resolve_row_filter, validate_read_only,
    validate_sql_allowed_objects, validate_sql_for_user,
};
use serde_json::json;

fn make_user(roles: &[&str], user_id: &str, tenant_id: &str) -> UserContext {
    UserContext::new(user_id, tenant_id, roles.iter().copied(), BTreeMap::new())
}

#[test]
fn role_based_tool_authorizer() {
    let mut src = SourceConfig::new("db", "mcp_stdio");
    src.allowed_roles = vec!["admin".to_owned(), "viewer".to_owned()];
    src.tool_permissions
        .insert("execute_sql".to_owned(), vec!["admin".to_owned()]);

    let admin = make_user(&["admin"], "u1", "t1");
    let viewer = make_user(&["viewer"], "u2", "t1");
    let guest = make_user(&["guest"], "u3", "t1");

    assert!(can_access_source(&src, &admin));
    assert!(can_access_source(&src, &viewer));
    assert!(!can_access_source(&src, &guest));

    assert!(can_call_tool(&src, "execute_sql", &admin));
    assert!(!can_call_tool(&src, "execute_sql", &viewer));
    assert!(can_call_tool(&src, "search_objects", &viewer));
    assert!(!can_call_tool(&src, "search_objects", &guest));
}

#[test]
fn allow_block_tool_filter() {
    let mut src = SourceConfig::new("db", "mcp_stdio");
    src.allow_tools = Some(vec![
        "search_objects".to_owned(),
        "execute_sql".to_owned(),
        "drop_table".to_owned(),
    ]);
    src.block_tools = vec!["drop_table".to_owned()];

    assert!(is_tool_exposed(&src, "search_objects"));
    assert!(is_tool_exposed(&src, "execute_sql"));
    assert!(!is_tool_exposed(&src, "drop_table"));
    assert!(!is_tool_exposed(&src, "unlisted"));
}

#[test]
fn extract_sql_referenced_objects_ignores_from_inside_expressions() {
    let queries = [
        "SELECT EXTRACT(YEAR FROM CURRENT_DATE) AS yr, COUNT(*) FROM public.vw_ott",
        "SELECT EXTRACT(MONTH FROM release_date) AS m FROM public.vw_ott",
        "SELECT TRIM(BOTH ' ' FROM title), SUBSTRING(title FROM 1 FOR 5) FROM public.vw_ott",
        "SELECT title FROM public.vw_ott WHERE genre IS DISTINCT FROM 'Unknown'",
        "SELECT gs FROM public.vw_ott, generate_series(1, 5) AS gs",
    ];
    for sql in queries {
        assert_eq!(
            extract_referenced_objects(sql, None).expect("extract"),
            vec!["public.vw_ott".to_owned()],
            "failed on: {sql}"
        );
        validate_sql_allowed_objects(sql, &["public.vw_ott"], "knowhere_dbhub", None)
            .expect("allowed");
    }

    // Comma joins and EXPLAIN statements must still catch disallowed objects
    let err = validate_sql_allowed_objects(
        "SELECT * FROM public.vw_ott, public.secret_table",
        &["public.vw_ott"],
        "knowhere_dbhub",
        None,
    )
    .expect_err("comma join secret_table");
    assert!(matches!(err, PolicyError::AccessDenied(ref m) if m.contains("secret_table")));

    let err = validate_sql_allowed_objects(
        "EXPLAIN SELECT EXTRACT(YEAR FROM CURRENT_DATE) FROM public.secret_table",
        &["public.vw_ott"],
        "knowhere_dbhub",
        None,
    )
    .expect_err("explain secret_table");
    assert!(matches!(err, PolicyError::AccessDenied(ref m) if m.contains("secret_table")));
}

#[test]
fn allowed_objects_restricts_schema_discovery_and_sql() {
    let rows = vec![
        json!({"schema": "public", "name": "vw_ott"}),
        json!({"schema": "public", "name": "secret_table"}),
    ];
    let filtered = filter_schema_objects(rows, &["public.vw_ott"], true);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0]["name"], "vw_ott");

    let mut src = SourceConfig::new("ott", "mcp_stdio");
    src.allowed_roles = vec!["viewer".to_owned()];
    src.allowed_objects = vec!["public.vw_ott".to_owned()];
    let viewer = make_user(&["viewer"], "u1", "t1");

    validate_sql_for_user("SELECT title FROM public.vw_ott", &src, &viewer).expect("allowed");
    let err = validate_sql_for_user("SELECT * FROM public.secret_table", &src, &viewer)
        .expect_err("disallowed");
    assert!(matches!(err, PolicyError::AccessDenied(ref m) if m.contains("secret_table")));

    // Empty allowed_objects preserves normal flow (unrestricted)
    let mut unrestricted = SourceConfig::new("open", "mcp_stdio");
    unrestricted.allowed_roles = vec!["viewer".to_owned()];
    validate_sql_for_user("SELECT * FROM any_table", &unrestricted, &viewer).expect("unrestricted");
}

#[test]
fn hierarchical_rbac_schema_projection_and_column_enforcement() {
    let mut src = SourceConfig::new("ott", "mcp_stdio");
    src.db_schema = Some(DbConfig {
        database: Some("ott".to_owned()),
        default_schema: Some("public".to_owned()),
        allowed_roles: vec![
            "admin".to_owned(),
            "finance_analyst".to_owned(),
            "viewer".to_owned(),
        ],
        objects: vec![
            DbObjectConfig {
                name: "movies".to_owned(),
                schema: Some("public".to_owned()),
                r#type: "view".to_owned(),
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
                        name: "title".to_owned(),
                        r#type: "text".to_owned(),
                        description: None,
                        allowed_roles: None,
                    },
                    ColumnConfig {
                        name: "revenue".to_owned(),
                        r#type: "numeric".to_owned(),
                        description: None,
                        allowed_roles: Some(vec!["admin".to_owned(), "finance_analyst".to_owned()]),
                    },
                ],
            },
            DbObjectConfig {
                name: "internal_audit".to_owned(),
                schema: Some("public".to_owned()),
                r#type: "table".to_owned(),
                description: None,
                allowed_roles: Some(vec!["admin".to_owned()]),
                columns: vec![ColumnConfig {
                    name: "event_id".to_owned(),
                    r#type: "integer".to_owned(),
                    description: None,
                    allowed_roles: None,
                }],
            },
        ],
    });

    let admin = make_user(&["admin"], "u1", "t1");
    let analyst = make_user(&["finance_analyst"], "u2", "t1");
    let viewer = make_user(&["viewer"], "u3", "t1");
    let guest = make_user(&["guest"], "u4", "t1");

    // Per-user schema projection
    let viewer_schema = build_user_schema(&src, &viewer);
    assert_eq!(viewer_schema.len(), 1);
    assert_eq!(viewer_schema[0].name, "movies");
    let viewer_cols: Vec<&str> = viewer_schema[0]
        .columns
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(viewer_cols, vec!["id", "title"]);

    let analyst_schema = build_user_schema(&src, &analyst);
    let analyst_cols: Vec<&str> = analyst_schema[0]
        .columns
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(analyst_cols, vec!["id", "title", "revenue"]);

    let admin_schema = build_user_schema(&src, &admin);
    let admin_objs: Vec<&str> = admin_schema.iter().map(|o| o.name.as_str()).collect();
    assert_eq!(admin_objs, vec!["movies", "internal_audit"]);
    assert!(build_user_schema(&src, &guest).is_empty());

    // Viewer permitted columns & COUNT(*) allowed
    validate_sql_for_user("SELECT id, title FROM public.movies", &src, &viewer).expect("ok");
    validate_sql_for_user("SELECT COUNT(*) FROM public.movies", &src, &viewer)
        .expect("count(*) allowed");

    // Viewer cannot SELECT * when restricted column exists
    let err = validate_sql_for_user("SELECT * FROM public.movies", &src, &viewer)
        .expect_err("select * blocked");
    assert!(matches!(err, PolicyError::AccessDenied(ref m) if m.contains("SELECT *")));

    // Viewer cannot query restricted column `revenue`
    let err = validate_sql_for_user("SELECT title, revenue FROM movies", &src, &viewer)
        .expect_err("revenue blocked");
    assert!(matches!(err, PolicyError::AccessDenied(ref m) if m.contains("revenue")));

    // Viewer & analyst cannot query admin-only `internal_audit`
    let err = validate_sql_for_user("SELECT event_id FROM internal_audit", &src, &viewer)
        .expect_err("internal_audit blocked for viewer");
    assert!(matches!(err, PolicyError::AccessDenied(ref m) if m.contains("internal_audit")));

    validate_sql_for_user("SELECT title, revenue FROM movies", &src, &analyst).expect("ok");
    let err = validate_sql_for_user("SELECT event_id FROM internal_audit", &src, &analyst)
        .expect_err("internal_audit blocked for analyst");
    assert!(matches!(err, PolicyError::AccessDenied(ref m) if m.contains("internal_audit")));

    // Admin can SELECT * on internal_audit (no restricted columns for admin)
    validate_sql_for_user("SELECT * FROM internal_audit", &src, &admin).expect("admin ok");

    // Guest has no permitted objects
    let err =
        validate_sql_for_user("SELECT id FROM movies", &src, &guest).expect_err("guest denied");
    assert!(matches!(err, PolicyError::AccessDenied(ref m) if m.contains("no permitted")));

    // Defense-in-depth disallowed columns helper
    let disallowed =
        disallowed_columns_for_query("SELECT id, title FROM public.movies", &src, &viewer)
            .expect("disallowed cols");
    assert_eq!(disallowed, BTreeSet::from(["revenue".to_owned()]));
}

#[test]
fn read_only_and_function_guardrails_and_cte_exclusion() {
    // DDL/DML, multi-statement, SELECT INTO, locking clauses rejected
    for bad in [
        "DROP TABLE movies",
        "DELETE FROM movies",
        "INSERT INTO movies VALUES (1)",
        "UPDATE movies SET title = 'x'",
        "SELECT 1; SELECT 2",
        "SELECT id INTO new_tbl FROM movies",
        "SELECT id FROM movies FOR UPDATE",
    ] {
        assert!(
            matches!(
                validate_read_only(bad, None),
                Err(PolicyError::NotReadOnly(_))
            ),
            "expected NotReadOnly for: {bad}"
        );
    }

    // Forbidden external scan functions rejected
    for bad in [
        "SELECT * FROM read_parquet('secret.parquet')",
        "SELECT * FROM delta_scan('s3://bucket/table')",
        "SELECT read_csv('a.csv')",
    ] {
        assert!(
            matches!(
                validate_read_only(bad, None),
                Err(PolicyError::ForbiddenFunction(_))
            ),
            "expected ForbiddenFunction for: {bad}"
        );
    }

    // Unparseable SQL fails closed
    assert!(matches!(
        validate_read_only("SELECT FROM WHERE ???", None),
        Err(PolicyError::Parse(_))
    ));

    // CTE names excluded from referenced objects
    let objs = extract_referenced_objects(
        "WITH recent AS (SELECT id FROM public.orders) SELECT id FROM recent",
        None,
    )
    .expect("extract with cte");
    assert_eq!(objs, vec!["public.orders".to_owned()]);
}

#[test]
fn row_policy_masking_and_row_filter() {
    let mut masked = BTreeMap::new();
    masked.insert(
        "viewer".to_owned(),
        vec!["margin".to_owned(), "email".to_owned()],
    );
    masked.insert("analyst".to_owned(), vec!["email".to_owned()]);

    let policy = TablePolicy {
        row_filter_column: Some("tenant_id".to_owned()),
        row_filter_claim: Some("tenant_id".to_owned()),
        masked_columns: masked,
    };

    let viewer = make_user(&["viewer"], "u1", "t1");
    assert_eq!(
        resolve_masked_columns(&policy, &viewer),
        BTreeSet::from(["email".to_owned(), "margin".to_owned()])
    );

    // Most permissive role wins (intersection)
    let dual = make_user(&["viewer", "analyst"], "u2", "t1");
    assert_eq!(
        resolve_masked_columns(&policy, &dual),
        BTreeSet::from(["email".to_owned()])
    );

    // Role not in masked_columns masks nothing -> intersection is empty
    let admin_viewer = make_user(&["viewer", "admin"], "u3", "t1");
    assert!(resolve_masked_columns(&policy, &admin_viewer).is_empty());

    // Row filter Equals
    assert_eq!(
        resolve_row_filter(&policy, &viewer),
        RowFilter::Equals {
            column: "tenant_id".to_owned(),
            value: "t1".to_owned(),
        }
    );

    // Row filter DenyAll when claim is missing
    let attr_policy = TablePolicy {
        row_filter_column: Some("region".to_owned()),
        row_filter_claim: Some("region".to_owned()),
        masked_columns: BTreeMap::new(),
    };
    assert_eq!(
        resolve_row_filter(&attr_policy, &viewer),
        RowFilter::DenyAll
    );

    // Row filter None when not configured
    assert_eq!(
        resolve_row_filter(&TablePolicy::default(), &viewer),
        RowFilter::None
    );
}
