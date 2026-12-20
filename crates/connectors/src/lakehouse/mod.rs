//! Open table format lakehouse abstractions and native DataFusion 56 connectors for
//! **Delta Lake** (`_delta_log`) and **Apache Iceberg** (`metadata/*.metadata.json` / REST).

pub mod delta;
pub mod iceberg;

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use datafusion::arrow::datatypes::{DataType, Field, Schema};
use datafusion::datasource::{MemTable, TableProvider};
use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use futures::{StreamExt, TryStreamExt};
use hyperd_core::auth::UserContext;
use hyperd_core::config::SourceConfig;
use hyperd_core::policy::{can_access_column, extract_referenced_objects, match_db_object};
use hyperd_engine::coercion::coerce_batches;
use hyperd_engine::storage::ConfinedObjectStore;
use hyperd_engine::{EngineConfig, EngineError, GovernedEngine, QueryResult};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::ConnectorError;

/// Metadata describing a single lakehouse table snapshot or Delta version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotInfo {
    pub table: String,
    pub format: String,
    /// Snapshot ID (Iceberg) or commit version (Delta Lake).
    pub snapshot_id: i64,
    /// Commit timestamp in epoch milliseconds.
    pub timestamp_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    pub active_files: usize,
}

/// Optional historical time-travel selector passed to `execute_sql`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimeTravelSpec {
    pub version: Option<i64>,
    pub snapshot_id: Option<i64>,
    pub as_of_timestamp_ms: Option<i64>,
}

impl TimeTravelSpec {
    pub fn is_requested(&self) -> bool {
        self.version.is_some() || self.snapshot_id.is_some() || self.as_of_timestamp_ms.is_some()
    }

    pub fn from_args(args: &Map<String, Value>) -> Self {
        Self {
            version: args.get("version").and_then(Value::as_i64),
            snapshot_id: args.get("snapshot_id").and_then(Value::as_i64),
            as_of_timestamp_ms: args
                .get("as_of_timestamp_ms")
                .or_else(|| args.get("as_of_timestamp"))
                .and_then(Value::as_i64),
        }
    }
}

/// Format-agnostic catalog trait for Open Table Formats (Delta, Iceberg, future Hudi/Paimon).
#[async_trait]
pub trait OpenTableCatalog: Send + Sync {
    async fn list_tables(&self) -> Result<Vec<String>, ConnectorError>;
    async fn list_snapshots(&self, table: &str) -> Result<Vec<SnapshotInfo>, ConnectorError>;
    async fn current_snapshot_key(&self) -> Option<String>;
}

/// Enforce role gating on lakehouse time-travel requests.
pub fn check_time_travel_authorized(
    source: &SourceConfig,
    user: &UserContext,
) -> Result<(), ConnectorError> {
    if source.allow_time_travel_roles.is_empty()
        || !user.has_any_role(&source.allow_time_travel_roles)
    {
        return Err(ConnectorError::Other(format!(
            "Access denied: user '{}' is not authorized for time-travel queries on source '{}'",
            user.user_id(),
            source.id
        )));
    }
    Ok(())
}

/// Return the subset of configured table names referenced by `sql`, falling back to all
/// configured tables if AST extraction cannot narrow the set.
pub(crate) fn select_referenced_tables(sql: &str, source: &SourceConfig) -> Vec<String> {
    let referenced = extract_referenced_objects(sql, source.sql_dialect).unwrap_or_default();
    if referenced.is_empty() {
        return source.tables.keys().cloned().collect();
    }
    let matched: Vec<String> = source
        .tables
        .keys()
        .filter(|name| {
            let lower = name.to_lowercase();
            referenced.contains(&lower)
                || referenced
                    .iter()
                    .any(|r| r.rsplit_once('.').is_some_and(|(_, short)| short == lower))
        })
        .cloned()
        .collect();
    if matched.is_empty() {
        source.tables.keys().cloned().collect()
    } else {
        matched
    }
}

/// Read a set of relative Parquet paths from a [`ConfinedObjectStore`] concurrently (up to 8
/// in flight) into a DataFusion [`TableProvider`], preserving zero-trust confinement and scan limits.
pub async fn load_parquet_paths_from_store(
    store: &ConfinedObjectStore,
    rel_paths: &[String],
) -> Result<Arc<dyn TableProvider>, ConnectorError> {
    let file_buffers: Vec<Vec<u8>> = futures::stream::iter(rel_paths.iter().cloned())
        .map(|rel| async move {
            store
                .read_bytes(&rel, None)
                .await
                .map_err(|e| ConnectorError::Other(e.to_string()))
        })
        .buffer_unordered(8)
        .try_collect()
        .await?;

    let mut batches = Vec::new();
    for bytes in file_buffers {
        let reader = ParquetRecordBatchReaderBuilder::try_new(bytes::Bytes::from(bytes))
            .map_err(EngineError::Parquet)?
            .build()
            .map_err(EngineError::Parquet)?;
        for b in reader {
            batches.push(b.map_err(EngineError::Arrow)?);
        }
    }
    let coerced = coerce_batches(batches)?;
    let schema = match coerced.first() {
        Some(b) => b.schema(),
        None => Arc::new(Schema::new(vec![Field::new(
            "empty_stub",
            DataType::Int64,
            true,
        )])),
    };
    let partitions = if coerced.is_empty() {
        vec![vec![]]
    } else {
        vec![coerced]
    };
    let mem = MemTable::try_new(schema, partitions).map_err(EngineError::DataFusion)?;
    Ok(Arc::new(mem))
}

/// Register resolved lakehouse table providers in a per-request [`GovernedEngine`] (always
/// applying current `DbConfig` column RBAC and `TablePolicy` RLS/masking) and execute `sql`.
pub async fn execute_governed_lakehouse_sql(
    source: &SourceConfig,
    engine_config: &EngineConfig,
    user: &UserContext,
    providers: Vec<(String, Arc<dyn TableProvider>)>,
    sql: &str,
) -> Result<QueryResult, ConnectorError> {
    let mut engine = GovernedEngine::new(user.clone(), engine_config.clone())?;
    for (table_name, provider) in providers {
        let policy = source.policies.get(&table_name);
        let allowed_cols: Option<BTreeSet<String>> = match_db_object(source, &table_name)
            .filter(|obj| !obj.columns.is_empty())
            .map(|obj| {
                obj.columns
                    .iter()
                    .filter(|col| can_access_column(source, obj, col, user))
                    .map(|col| col.name.clone())
                    .collect()
            });
        engine.register_provider(&table_name, provider, policy, allowed_cols.as_ref())?;
    }
    Ok(engine.execute_json(sql).await?)
}
