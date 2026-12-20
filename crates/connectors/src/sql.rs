//! Native relational database connectors (`sqlx`: SQLite and PostgreSQL).
//!
//! Executes read-only SQL against relational databases, converts rows to JSON, and enforces
//! configured `TablePolicy` (RLS & column masking) via [`GovernedEngine`].

use std::time::Duration;

use async_trait::async_trait;
use futures::TryStreamExt;
use hyperd_core::auth::UserContext;
use hyperd_core::config::SourceConfig;
use hyperd_engine::{EngineConfig, GovernedEngine, QueryResult};
use serde_json::{Map, Value, json};
use sqlx::{Column, Row, TypeInfo};

use crate::{ConnectorError, ProbeResult, SourceConnector, ToolDescriptor};

enum SqlBackend {
    #[cfg(feature = "db-sqlite")]
    Sqlite(sqlx::SqlitePool),
    #[cfg(feature = "db-postgres")]
    Postgres(sqlx::PgPool),
}

/// Governed relational SQL database connector (`sqlite`, `postgres` / `postgresql`).
pub struct SqlConnector {
    source: SourceConfig,
    backend: SqlBackend,
    engine_config: EngineConfig,
}

impl SqlConnector {
    /// Connect to the relational database specified by `source.url`.
    pub async fn connect(
        source: SourceConfig,
        engine_config: EngineConfig,
    ) -> Result<Self, ConnectorError> {
        let dsn = source.url.as_deref().ok_or_else(|| {
            ConnectorError::Other(format!(
                "SQL source '{}' requires `url` (connection string)",
                source.id
            ))
        })?;

        let backend = match source.source_type.as_str() {
            #[cfg(feature = "db-sqlite")]
            "sqlite" => {
                let pool = sqlx::sqlite::SqlitePoolOptions::new()
                    .max_connections(16)
                    .acquire_timeout(Duration::from_secs(10))
                    .idle_timeout(Duration::from_secs(300))
                    .connect(dsn)
                    .await
                    .map_err(|e| ConnectorError::ProbeFailed {
                        source_id: source.id.clone(),
                        message: e.to_string(),
                    })?;
                SqlBackend::Sqlite(pool)
            }
            #[cfg(feature = "db-postgres")]
            "postgres" | "postgresql" => {
                let pool = sqlx::postgres::PgPoolOptions::new()
                    .max_connections(16)
                    .acquire_timeout(Duration::from_secs(10))
                    .idle_timeout(Duration::from_secs(300))
                    .connect(dsn)
                    .await
                    .map_err(|e| ConnectorError::ProbeFailed {
                        source_id: source.id.clone(),
                        message: e.to_string(),
                    })?;
                SqlBackend::Postgres(pool)
            }
            other => {
                return Err(ConnectorError::Other(format!(
                    "Unsupported or disabled SQL source type '{other}'"
                )));
            }
        };

        Ok(Self {
            source,
            backend,
            engine_config,
        })
    }

    async fn discover_schema(&self) -> Result<Vec<Value>, ConnectorError> {
        match &self.backend {
            #[cfg(feature = "db-sqlite")]
            SqlBackend::Sqlite(pool) => {
                let tables = sqlx::query(
                    "SELECT name, type FROM sqlite_master \
                     WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name",
                )
                .fetch_all(pool)
                .await
                .map_err(|e| ConnectorError::ProbeFailed {
                    source_id: self.source.id.clone(),
                    message: e.to_string(),
                })?;

                let mut out = Vec::with_capacity(tables.len());
                for row in tables {
                    let name: String = row.try_get("name").unwrap_or_default();
                    let kind: String = row.try_get("type").unwrap_or_else(|_| "table".to_owned());
                    let escaped = name.replace('"', "\"\"");
                    let cols_q = format!("PRAGMA table_info(\"{escaped}\")");
                    let col_rows = sqlx::query(sqlx::AssertSqlSafe(cols_q))
                        .fetch_all(pool)
                        .await
                        .unwrap_or_default();
                    let cols: Vec<Value> = col_rows
                        .into_iter()
                        .map(|c| {
                            let cname: String = c.try_get("name").unwrap_or_default();
                            let ctype: String =
                                c.try_get("type").unwrap_or_else(|_| "text".to_owned());
                            json!({ "name": cname, "type": ctype })
                        })
                        .collect();
                    out.push(json!({
                        "name": name,
                        "type": kind,
                        "columns": cols,
                    }));
                }
                Ok(out)
            }
            #[cfg(feature = "db-postgres")]
            SqlBackend::Postgres(pool) => {
                let rows = sqlx::query(
                    "SELECT table_schema, table_name, column_name, data_type \
                     FROM information_schema.columns \
                     WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
                     ORDER BY table_schema, table_name, ordinal_position",
                )
                .fetch_all(pool)
                .await
                .map_err(|e| ConnectorError::ProbeFailed {
                    source_id: self.source.id.clone(),
                    message: e.to_string(),
                })?;

                let mut grouped: std::collections::BTreeMap<(String, String), Vec<Value>> =
                    std::collections::BTreeMap::new();
                for r in rows {
                    let schema: String = r.try_get("table_schema").unwrap_or_default();
                    let table: String = r.try_get("table_name").unwrap_or_default();
                    let col: String = r.try_get("column_name").unwrap_or_default();
                    let dtype: String = r.try_get("data_type").unwrap_or_default();
                    grouped
                        .entry((schema, table))
                        .or_default()
                        .push(json!({ "name": col, "type": dtype }));
                }
                Ok(grouped
                    .into_iter()
                    .map(|((schema, name), columns)| {
                        json!({
                            "schema": schema,
                            "name": name,
                            "type": "table",
                            "columns": columns,
                        })
                    })
                    .collect())
            }
        }
    }

    /// Stream rows from the underlying database up to an optional row limit (`Some(n)` stops
    /// pulling after `n + 1` rows so callers can detect truncation without unbounded memory).
    async fn query_rows_bounded(
        &self,
        sql: &str,
        max_rows: Option<usize>,
    ) -> Result<(Vec<Value>, bool), ConnectorError> {
        let cap = max_rows.unwrap_or(usize::MAX);
        match &self.backend {
            #[cfg(feature = "db-sqlite")]
            SqlBackend::Sqlite(pool) => {
                let mut stream = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned())).fetch(pool);
                let mut rows = Vec::new();
                let mut truncated = false;
                while let Some(row) = stream
                    .try_next()
                    .await
                    .map_err(|e| ConnectorError::Other(format!("SQLite query failed: {e}")))?
                {
                    if rows.len() >= cap {
                        truncated = true;
                        break;
                    }
                    rows.push(sqlite_row_to_json(&row));
                }
                Ok((rows, truncated))
            }
            #[cfg(feature = "db-postgres")]
            SqlBackend::Postgres(pool) => {
                let mut stream = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned())).fetch(pool);
                let mut rows = Vec::new();
                let mut truncated = false;
                while let Some(row) = stream
                    .try_next()
                    .await
                    .map_err(|e| ConnectorError::Other(format!("PostgreSQL query failed: {e}")))?
                {
                    if rows.len() >= cap {
                        truncated = true;
                        break;
                    }
                    rows.push(pg_row_to_json(&row));
                }
                Ok((rows, truncated))
            }
        }
    }
}

#[cfg(feature = "db-sqlite")]
fn sqlite_row_to_json(row: &sqlx::sqlite::SqliteRow) -> Value {
    let mut map = Map::new();
    for (idx, col) in row.columns().iter().enumerate() {
        let name = col.name().to_owned();
        let val = if let Ok(v) = row.try_get::<Option<i64>, _>(idx) {
            v.map_or(Value::Null, |n| json!(n))
        } else if let Ok(v) = row.try_get::<Option<f64>, _>(idx) {
            v.map_or(Value::Null, |n| json!(n))
        } else if let Ok(v) = row.try_get::<Option<bool>, _>(idx) {
            v.map_or(Value::Null, Value::Bool)
        } else if let Ok(v) = row.try_get::<Option<String>, _>(idx) {
            v.map_or(Value::Null, Value::String)
        } else {
            Value::Null
        };
        map.insert(name, val);
    }
    Value::Object(map)
}

#[cfg(feature = "db-postgres")]
fn pg_row_to_json(row: &sqlx::postgres::PgRow) -> Value {
    let mut map = Map::new();
    for (idx, col) in row.columns().iter().enumerate() {
        let name = col.name().to_owned();
        let type_name = col.type_info().name();
        let val = match type_name {
            "BOOL" => row
                .try_get::<Option<bool>, _>(idx)
                .ok()
                .flatten()
                .map_or(Value::Null, Value::Bool),
            "INT2" => row
                .try_get::<Option<i16>, _>(idx)
                .ok()
                .flatten()
                .map_or(Value::Null, |n| json!(n)),
            "INT4" => row
                .try_get::<Option<i32>, _>(idx)
                .ok()
                .flatten()
                .map_or(Value::Null, |n| json!(n)),
            "INT8" => row
                .try_get::<Option<i64>, _>(idx)
                .ok()
                .flatten()
                .map_or(Value::Null, |n| json!(n)),
            "FLOAT4" => row
                .try_get::<Option<f32>, _>(idx)
                .ok()
                .flatten()
                .map_or(Value::Null, |n| json!(n)),
            "FLOAT8" => row
                .try_get::<Option<f64>, _>(idx)
                .ok()
                .flatten()
                .map_or(Value::Null, |n| json!(n)),
            "JSON" | "JSONB" => row
                .try_get::<Option<Value>, _>(idx)
                .ok()
                .flatten()
                .unwrap_or(Value::Null),
            _ => row
                .try_get::<Option<String>, _>(idx)
                .ok()
                .flatten()
                .map_or(Value::Null, Value::String),
        };
        map.insert(name, val);
    }
    Value::Object(map)
}

#[async_trait]
impl SourceConnector for SqlConnector {
    async fn probe(&self) -> Result<ProbeResult, ConnectorError> {
        let cached_schema = if self
            .source
            .db_schema
            .as_ref()
            .is_some_and(|db| db.has_static_schema())
        {
            None
        } else {
            Some(self.discover_schema().await?)
        };

        let tools = vec![
            ToolDescriptor {
                source_id: self.source.id.clone(),
                name: format!("{}__search_objects", self.source.id),
                raw_name: "search_objects".to_owned(),
                description: format!("Discover tables and views in '{}'", self.source.id),
                input_schema: json!({ "type": "object", "properties": {} }),
            },
            ToolDescriptor {
                source_id: self.source.id.clone(),
                name: format!("{}__execute_sql", self.source.id),
                raw_name: "execute_sql".to_owned(),
                description: format!("Execute read-only SQL against '{}'", self.source.id),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "sql": { "type": "string", "description": "Read-only SQL SELECT query" }
                    },
                    "required": ["sql"]
                }),
            },
        ];

        Ok(ProbeResult {
            tools,
            cached_schema,
        })
    }

    async fn call_tool(
        &self,
        raw_name: &str,
        arguments: &Map<String, Value>,
        user: &UserContext,
    ) -> Result<QueryResult, ConnectorError> {
        match raw_name {
            "search_objects" => {
                let rows = self.discover_schema().await?;
                let total_rows = rows.len();
                Ok(QueryResult {
                    rows,
                    total_rows,
                    truncated: false,
                })
            }
            "execute_sql" => {
                let sql = arguments
                    .get("sql")
                    .or_else(|| arguments.get("query"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ConnectorError::InvalidArguments("Missing 'sql' string argument".to_owned())
                    })?;

                // Check if any TablePolicy matches a referenced table before streaming.
                let matched_policy = if !self.source.policies.is_empty()
                    && let Ok(refs) = hyperd_core::policy::extract_referenced_objects(
                        sql,
                        self.source.sql_dialect,
                    ) {
                    refs.iter().find_map(|r| {
                        self.source.policies.get(r).or_else(|| {
                            r.rsplit_once('.')
                                .and_then(|(_, short)| self.source.policies.get(short))
                        })
                    })
                } else {
                    None
                };

                if let Some(policy) = matched_policy {
                    let (rows, _) = self.query_rows_bounded(sql, None).await?;
                    if rows.is_empty() {
                        return Ok(QueryResult {
                            rows: Vec::new(),
                            total_rows: 0,
                            truncated: false,
                        });
                    }
                    let mut engine = GovernedEngine::new(user.clone(), self.engine_config.clone())?;
                    engine.register_json_rows("sql_result", &rows, Some(policy), None)?;
                    return Ok(engine.execute_json("SELECT * FROM sql_result").await?);
                }

                // No post-filter RLS needed: stream with hard max_result_rows & max_response_bytes caps.
                let max_rows = self.engine_config.max_result_rows;
                let max_bytes = self.engine_config.max_response_bytes;
                let (raw_rows, mut truncated) =
                    self.query_rows_bounded(sql, Some(max_rows)).await?;

                let mut rows = Vec::with_capacity(raw_rows.len());
                let mut byte_count = 2usize;
                for val in raw_rows {
                    let approx = serde_json::to_string(&val)
                        .map_err(|e| ConnectorError::Other(e.to_string()))?
                        .len()
                        + 1;
                    if byte_count + approx > max_bytes && !rows.is_empty() {
                        truncated = true;
                        break;
                    }
                    byte_count += approx;
                    rows.push(val);
                }
                let total_rows = rows.len();
                Ok(QueryResult {
                    rows,
                    total_rows,
                    truncated,
                })
            }
            other => Err(ConnectorError::UnsupportedTool {
                source_id: self.source.id.clone(),
                tool: other.to_owned(),
            }),
        }
    }

    fn is_persistent(&self) -> bool {
        true
    }

    async fn close(&self) -> Result<(), ConnectorError> {
        match &self.backend {
            #[cfg(feature = "db-sqlite")]
            SqlBackend::Sqlite(pool) => pool.close().await,
            #[cfg(feature = "db-postgres")]
            SqlBackend::Postgres(pool) => pool.close().await,
        }
        Ok(())
    }
}
