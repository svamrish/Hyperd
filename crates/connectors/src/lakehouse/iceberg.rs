//! Apache Iceberg metadata (`metadata/*.metadata.json`) connector on DataFusion 56 +
//! [`ConfinedObjectStore`].
//!
//! Reads Iceberg v1/v2 table metadata JSON, resolves snapshot history and Parquet data files
//! (with role-gated `snapshot_id` / `as_of_timestamp_ms` time travel), and enforces current
//! RBAC, RLS, and column masking inside [`hyperd_engine::GovernedEngine`].

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use datafusion::datasource::TableProvider;
use hyperd_core::auth::UserContext;
use hyperd_core::config::SourceConfig;
use hyperd_engine::storage::ConfinedObjectStore;
use hyperd_engine::{EngineConfig, QueryResult};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::lakehouse::{
    OpenTableCatalog, SnapshotInfo, TimeTravelSpec, check_time_travel_authorized,
    execute_governed_lakehouse_sql, load_parquet_paths_from_store, select_referenced_tables,
};
use crate::{ConnectorError, ProbeResult, SourceConnector, ToolDescriptor};

#[derive(Debug, Deserialize)]
struct IcebergMetadata {
    #[serde(rename = "current-snapshot-id", default)]
    current_snapshot_id: Option<i64>,
    #[serde(default)]
    snapshots: Vec<IcebergSnapshot>,
}

#[derive(Debug, Deserialize)]
struct IcebergSnapshot {
    #[serde(rename = "snapshot-id")]
    snapshot_id: i64,
    #[serde(rename = "timestamp-ms", default)]
    timestamp_ms: i64,
    #[serde(default)]
    summary: BTreeMap<String, String>,
    /// Optional explicit data-file list (JSON array of relative Parquet paths) or manifest-list path.
    #[serde(rename = "manifest-list", default)]
    manifest_list: Option<String>,
}

/// Governed Apache Iceberg connector supporting snapshot listing, role-gated time travel,
/// immutable metadata caching, snapshot-aware cache keys, and cross-source federation.
pub struct IcebergConnector {
    source: SourceConfig,
    store: ConfinedObjectStore,
    engine_config: EngineConfig,
    latest_providers: BTreeMap<String, Arc<dyn TableProvider>>,
    /// Cache of parsed immutable `*.metadata.json` files keyed by relative metadata path.
    metadata_cache: RwLock<HashMap<String, Arc<IcebergMetadata>>>,
}

impl IcebergConnector {
    pub async fn new(
        source: SourceConfig,
        engine_config: EngineConfig,
    ) -> Result<Self, ConnectorError> {
        let storage_cfg = source.storage.as_ref().ok_or_else(|| {
            ConnectorError::Other(format!(
                "Iceberg source '{}' requires a `storage` configuration block",
                source.id
            ))
        })?;
        let store = ConfinedObjectStore::from_config(storage_cfg, source.scan_limits.clone())
            .map_err(|e| ConnectorError::Other(e.to_string()))?;

        let mut connector = Self {
            source,
            store,
            engine_config,
            latest_providers: BTreeMap::new(),
            metadata_cache: RwLock::new(HashMap::new()),
        };

        let table_names: Vec<String> = connector.source.tables.keys().cloned().collect();
        for name in table_names {
            let (_, files) = connector
                .resolve_snapshot_files(&name, &TimeTravelSpec::default())
                .await?;
            let provider = load_parquet_paths_from_store(&connector.store, &files).await?;
            connector.latest_providers.insert(name, provider);
        }

        Ok(connector)
    }

    async fn load_latest_metadata(
        &self,
        table: &str,
    ) -> Result<(String, Arc<IcebergMetadata>), ConnectorError> {
        let loc = self.source.tables.get(table).ok_or_else(|| {
            ConnectorError::Other(format!(
                "Unknown Iceberg table '{table}' on source '{}'",
                self.source.id
            ))
        })?;
        let base = loc.location.trim_matches('/');
        let meta_prefix = if base.is_empty() {
            "metadata".to_owned()
        } else {
            format!("{base}/metadata")
        };

        let entries = self
            .store
            .list_files(Some(&meta_prefix))
            .await
            .map_err(|e| ConnectorError::Other(e.to_string()))?;

        let mut meta_files: Vec<String> = entries
            .into_iter()
            .filter(|e| e.path.ends_with(".metadata.json"))
            .map(|e| e.path)
            .collect();
        meta_files.sort();

        let latest_path = meta_files.pop().ok_or_else(|| {
            ConnectorError::Other(format!(
                "No Iceberg *.metadata.json files found under '{meta_prefix}'"
            ))
        })?;

        if let Some(cached) = self
            .metadata_cache
            .read()
            .ok()
            .and_then(|map| map.get(&latest_path).cloned())
        {
            return Ok((base.to_owned(), cached));
        }

        let bytes = self
            .store
            .read_bytes(&latest_path, None)
            .await
            .map_err(|e| ConnectorError::Other(e.to_string()))?;
        let meta = Arc::new(
            serde_json::from_slice::<IcebergMetadata>(&bytes).map_err(|e| {
                ConnectorError::Other(format!("Invalid Iceberg metadata '{latest_path}': {e}"))
            })?,
        );
        if let Ok(mut map) = self.metadata_cache.write() {
            map.insert(latest_path, Arc::clone(&meta));
        }
        Ok((base.to_owned(), meta))
    }

    async fn resolve_files_for_snapshot(
        &self,
        table: &str,
        base: &str,
        snap: &IcebergSnapshot,
    ) -> Result<(SnapshotInfo, Vec<String>), ConnectorError> {
        let files: Vec<String> = if let Some(ml) = snap
            .manifest_list
            .as_deref()
            .filter(|p| p.ends_with(".json"))
        {
            let ml_path = join_rel(base, ml);
            let raw = self
                .store
                .read_bytes(&ml_path, None)
                .await
                .map_err(|e| ConnectorError::Other(e.to_string()))?;
            let parsed: Vec<String> = serde_json::from_slice(&raw).map_err(|e| {
                ConnectorError::Other(format!("Invalid JSON manifest '{ml_path}': {e}"))
            })?;
            parsed.into_iter().map(|p| join_rel(base, &p)).collect()
        } else if let Some(csv) = snap.summary.get("data-files") {
            csv.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|p| join_rel(base, p))
                .collect()
        } else {
            let data_prefix = join_rel(base, "data");
            self.store
                .list_files(Some(&data_prefix))
                .await
                .map_err(|e| ConnectorError::Other(e.to_string()))?
                .into_iter()
                .filter(|e| e.path.ends_with(".parquet") || e.path.ends_with(".pq"))
                .map(|e| e.path)
                .collect()
        };

        let info = SnapshotInfo {
            table: table.to_owned(),
            format: "iceberg".to_owned(),
            snapshot_id: snap.snapshot_id,
            timestamp_ms: snap.timestamp_ms,
            operation: snap.summary.get("operation").cloned(),
            active_files: files.len(),
        };
        Ok((info, files))
    }

    async fn resolve_snapshot_files(
        &self,
        table: &str,
        tt: &TimeTravelSpec,
    ) -> Result<(SnapshotInfo, Vec<String>), ConnectorError> {
        let (base, meta) = self.load_latest_metadata(table).await?;
        let target_id = tt.snapshot_id.or(tt.version);

        let snap = if let Some(sid) = target_id {
            meta.snapshots
                .iter()
                .find(|s| s.snapshot_id == sid)
                .ok_or_else(|| {
                    ConnectorError::Other(format!("Iceberg snapshot {sid} not found for '{table}'"))
                })?
        } else if let Some(ts) = tt.as_of_timestamp_ms {
            meta.snapshots
                .iter()
                .rev()
                .find(|s| s.timestamp_ms <= ts)
                .ok_or_else(|| {
                    ConnectorError::Other(format!(
                        "No Iceberg snapshot at or before timestamp {ts} for '{table}'"
                    ))
                })?
        } else if let Some(cur_id) = meta.current_snapshot_id {
            meta.snapshots
                .iter()
                .find(|s| s.snapshot_id == cur_id)
                .or_else(|| meta.snapshots.last())
                .ok_or_else(|| {
                    ConnectorError::Other(format!("Iceberg table '{table}' has no snapshots"))
                })?
        } else {
            meta.snapshots.last().ok_or_else(|| {
                ConnectorError::Other(format!("Iceberg table '{table}' has no snapshots"))
            })?
        };

        self.resolve_files_for_snapshot(table, &base, snap).await
    }
}

fn join_rel(base: &str, rel: &str) -> String {
    let clean = rel.trim_start_matches('/');
    if base.is_empty() || clean.starts_with(&format!("{base}/")) {
        clean.to_owned()
    } else {
        format!("{base}/{clean}")
    }
}

#[async_trait]
impl OpenTableCatalog for IcebergConnector {
    async fn list_tables(&self) -> Result<Vec<String>, ConnectorError> {
        Ok(self.source.tables.keys().cloned().collect())
    }

    async fn list_snapshots(&self, table: &str) -> Result<Vec<SnapshotInfo>, ConnectorError> {
        let (base, meta) = self.load_latest_metadata(table).await?;
        let mut out = Vec::with_capacity(meta.snapshots.len());
        for snap in &meta.snapshots {
            let (info, _) = self.resolve_files_for_snapshot(table, &base, snap).await?;
            out.push(info);
        }
        Ok(out)
    }

    async fn current_snapshot_key(&self) -> Option<String> {
        let mut parts = Vec::new();
        for table in self.source.tables.keys() {
            if let Ok((_, meta)) = self.load_latest_metadata(table).await
                && let Some(sid) = meta
                    .current_snapshot_id
                    .or_else(|| meta.snapshots.last().map(|s| s.snapshot_id))
            {
                parts.push(format!("{table}:s{sid}"));
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(","))
        }
    }
}

#[async_trait]
impl SourceConnector for IcebergConnector {
    async fn probe(&self) -> Result<ProbeResult, ConnectorError> {
        let mut schema_rows = Vec::new();
        for (name, provider) in &self.latest_providers {
            let cols: Vec<Value> = provider
                .schema()
                .fields()
                .iter()
                .map(|f| json!({ "name": f.name(), "type": format!("{}", f.data_type()) }))
                .collect();
            schema_rows.push(json!({
                "name": name,
                "type": "iceberg_table",
                "columns": cols,
            }));
        }

        let tools = vec![
            ToolDescriptor {
                source_id: self.source.id.clone(),
                name: format!("{}__execute_sql", self.source.id),
                raw_name: "execute_sql".to_owned(),
                description: format!(
                    "Execute read-only SQL against Apache Iceberg source '{}' (supports role-gated snapshot_id/as_of_timestamp_ms time travel)",
                    self.source.id
                ),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "sql": { "type": "string" },
                        "snapshot_id": { "type": "integer", "description": "Optional Iceberg snapshot ID for time travel" },
                        "as_of_timestamp_ms": { "type": "integer", "description": "Optional epoch-ms timestamp for time travel" }
                    },
                    "required": ["sql"]
                }),
            },
            ToolDescriptor {
                source_id: self.source.id.clone(),
                name: format!("{}__list_snapshots", self.source.id),
                raw_name: "list_snapshots".to_owned(),
                description: format!("List Apache Iceberg snapshots for '{}'", self.source.id),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "table": { "type": "string", "description": "Optional table name" }
                    }
                }),
            },
        ];

        Ok(ProbeResult {
            tools,
            cached_schema: Some(schema_rows),
        })
    }

    async fn call_tool(
        &self,
        raw_name: &str,
        arguments: &Map<String, Value>,
        user: &UserContext,
    ) -> Result<QueryResult, ConnectorError> {
        match raw_name {
            "list_snapshots" => {
                check_time_travel_authorized(&self.source, user)?;
                let tables: Vec<String> = match arguments.get("table").and_then(Value::as_str) {
                    Some(t) => vec![t.to_owned()],
                    None => self.list_tables().await?,
                };
                let mut rows = Vec::new();
                for t in tables {
                    for snap in self.list_snapshots(&t).await? {
                        if let Ok(val) = serde_json::to_value(snap) {
                            rows.push(val);
                        }
                    }
                }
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

                let tt = TimeTravelSpec::from_args(arguments);
                if tt.is_requested() {
                    check_time_travel_authorized(&self.source, user)?;
                }

                let target_tables = select_referenced_tables(sql, &self.source);
                let mut providers = Vec::with_capacity(target_tables.len());
                for table in target_tables {
                    let (_, files) = self.resolve_snapshot_files(&table, &tt).await?;
                    let provider = load_parquet_paths_from_store(&self.store, &files).await?;
                    providers.push((table, provider));
                }

                execute_governed_lakehouse_sql(
                    &self.source,
                    &self.engine_config,
                    user,
                    providers,
                    sql,
                )
                .await
            }
            other => Err(ConnectorError::UnsupportedTool {
                source_id: self.source.id.clone(),
                tool: other.to_owned(),
            }),
        }
    }

    fn table_providers(&self) -> BTreeMap<String, Arc<dyn TableProvider>> {
        self.latest_providers.clone()
    }

    async fn snapshot_key(&self) -> Option<String> {
        self.current_snapshot_key().await
    }
}
