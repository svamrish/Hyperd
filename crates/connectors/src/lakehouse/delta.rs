//! Native Delta Lake (`_delta_log`) connector on DataFusion 56 + [`ConfinedObjectStore`].
//!
//! Replays Delta transaction logs (`_delta_log/00000000000000000000.json`, ...) up to the
//! latest version or a role-gated time-travel version/timestamp, then scans active Parquet
//! files inside [`hyperd_engine::GovernedEngine`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use datafusion::datasource::TableProvider;
use hyperd_core::auth::UserContext;
use hyperd_core::config::SourceConfig;
use hyperd_engine::storage::ConfinedObjectStore;
use hyperd_engine::{EngineConfig, QueryResult};
use serde_json::{Map, Value, json};

use crate::lakehouse::{
    OpenTableCatalog, SnapshotInfo, TimeTravelSpec, check_time_travel_authorized,
    execute_governed_lakehouse_sql, load_parquet_paths_from_store, select_referenced_tables,
};
use crate::{ConnectorError, ProbeResult, SourceConnector, ToolDescriptor};

/// Parsed actions from a single immutable `_delta_log/<version>.json` commit file.
#[derive(Debug, Clone)]
struct ParsedCommit {
    added: Vec<String>,
    removed: Vec<String>,
    timestamp_ms: i64,
    operation: Option<String>,
}

/// Governed Delta Lake connector supporting snapshot history, role-gated time travel,
/// immutable commit-log caching, snapshot-aware cache keys, and cross-source federation.
pub struct DeltaLakeConnector {
    source: SourceConfig,
    store: ConfinedObjectStore,
    engine_config: EngineConfig,
    /// Latest-version providers pre-loaded at construction for federated queries.
    latest_providers: BTreeMap<String, Arc<dyn TableProvider>>,
    /// Cache of parsed immutable `_delta_log/*.json` files keyed by relative log path.
    commit_cache: RwLock<HashMap<String, ParsedCommit>>,
}

impl DeltaLakeConnector {
    pub async fn new(
        source: SourceConfig,
        engine_config: EngineConfig,
    ) -> Result<Self, ConnectorError> {
        let storage_cfg = source.storage.as_ref().ok_or_else(|| {
            ConnectorError::Other(format!(
                "Delta Lake source '{}' requires a `storage` configuration block",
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
            commit_cache: RwLock::new(HashMap::new()),
        };

        let table_names: Vec<String> = connector.source.tables.keys().cloned().collect();
        for name in table_names {
            let (_, files) = connector
                .resolve_table_files(&name, &TimeTravelSpec::default())
                .await?;
            let provider = load_parquet_paths_from_store(&connector.store, &files).await?;
            connector.latest_providers.insert(name, provider);
        }

        Ok(connector)
    }

    async fn read_log_versions(&self, table: &str) -> Result<Vec<(i64, String)>, ConnectorError> {
        let loc = self.source.tables.get(table).ok_or_else(|| {
            ConnectorError::Other(format!(
                "Unknown Delta table '{table}' on source '{}'",
                self.source.id
            ))
        })?;
        let base = loc.location.trim_matches('/');
        let log_prefix = if base.is_empty() {
            "_delta_log".to_owned()
        } else {
            format!("{base}/_delta_log")
        };

        let entries = self
            .store
            .list_files(Some(&log_prefix))
            .await
            .map_err(|e| ConnectorError::Other(e.to_string()))?;

        let mut versions = Vec::new();
        for entry in entries {
            let fname = entry.path.rsplit('/').next().unwrap_or(entry.path.as_str());
            if let Some(stem) = fname.strip_suffix(".json")
                && let Ok(ver) = stem.parse::<i64>()
            {
                versions.push((ver, entry.path));
            }
        }
        versions.sort_by_key(|(v, _)| *v);
        if versions.is_empty() {
            return Err(ConnectorError::Other(format!(
                "No Delta transaction log files found under '{log_prefix}'"
            )));
        }
        Ok(versions)
    }

    async fn replay_history(
        &self,
        table: &str,
    ) -> Result<Vec<(SnapshotInfo, Vec<String>)>, ConnectorError> {
        let loc = self
            .source
            .tables
            .get(table)
            .ok_or_else(|| ConnectorError::Other(format!("Unknown Delta table '{table}'")))?;
        let base = loc.location.trim_matches('/');
        let versions = self.read_log_versions(table).await?;

        let mut active: BTreeSet<String> = BTreeSet::new();
        let mut history = Vec::with_capacity(versions.len());

        for (ver, log_path) in versions {
            let cached = self
                .commit_cache
                .read()
                .ok()
                .and_then(|map| map.get(&log_path).cloned());

            let commit = match cached {
                Some(c) => c,
                None => {
                    let raw = self
                        .store
                        .read_bytes(&log_path, None)
                        .await
                        .map_err(|e| ConnectorError::Other(e.to_string()))?;
                    let text = String::from_utf8(raw).map_err(|e| {
                        ConnectorError::Other(format!("Invalid UTF-8 in Delta log: {e}"))
                    })?;

                    let mut added = Vec::new();
                    let mut removed = Vec::new();
                    let mut timestamp_ms: i64 = 0;
                    let mut operation: Option<String> = None;

                    for line in text.lines() {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let action: Value = serde_json::from_str(trimmed).map_err(|e| {
                            ConnectorError::Other(format!(
                                "Invalid Delta action JSON in '{log_path}': {e}"
                            ))
                        })?;

                        if let Some(add) = action.get("add")
                            && let Some(rel) = add.get("path").and_then(Value::as_str)
                        {
                            added.push(join_rel(base, rel));
                            if timestamp_ms == 0
                                && let Some(ts) =
                                    add.get("modificationTime").and_then(Value::as_i64)
                            {
                                timestamp_ms = ts;
                            }
                        }
                        if let Some(remove) = action.get("remove")
                            && let Some(rel) = remove.get("path").and_then(Value::as_str)
                        {
                            removed.push(join_rel(base, rel));
                        }
                        if let Some(ci) = action.get("commitInfo") {
                            if let Some(ts) = ci.get("timestamp").and_then(Value::as_i64) {
                                timestamp_ms = ts;
                            }
                            if let Some(op) = ci.get("operation").and_then(Value::as_str) {
                                operation = Some(op.to_owned());
                            }
                        }
                    }

                    let parsed = ParsedCommit {
                        added,
                        removed,
                        timestamp_ms,
                        operation,
                    };
                    if let Ok(mut map) = self.commit_cache.write() {
                        map.insert(log_path.clone(), parsed.clone());
                    }
                    parsed
                }
            };

            for path in &commit.added {
                active.insert(path.clone());
            }
            for path in &commit.removed {
                active.remove(path);
            }

            let files: Vec<String> = active.iter().cloned().collect();
            let info = SnapshotInfo {
                table: table.to_owned(),
                format: "delta".to_owned(),
                snapshot_id: ver,
                timestamp_ms: commit.timestamp_ms,
                operation: commit.operation,
                active_files: files.len(),
            };
            history.push((info, files));
        }

        Ok(history)
    }

    async fn resolve_table_files(
        &self,
        table: &str,
        tt: &TimeTravelSpec,
    ) -> Result<(SnapshotInfo, Vec<String>), ConnectorError> {
        let history = self.replay_history(table).await?;
        let target_version = tt.version.or(tt.snapshot_id);

        if let Some(ver) = target_version {
            return history
                .into_iter()
                .find(|(info, _)| info.snapshot_id == ver)
                .ok_or_else(|| {
                    ConnectorError::Other(format!("Delta version {ver} not found for '{table}'"))
                });
        }

        if let Some(ts) = tt.as_of_timestamp_ms {
            return history
                .into_iter()
                .rev()
                .find(|(info, _)| info.timestamp_ms <= ts)
                .ok_or_else(|| {
                    ConnectorError::Other(format!(
                        "No Delta version at or before timestamp {ts} for '{table}'"
                    ))
                });
        }

        history
            .into_iter()
            .last()
            .ok_or_else(|| ConnectorError::Other(format!("Delta table '{table}' has no versions")))
    }
}

fn join_rel(base: &str, rel: &str) -> String {
    let clean_rel = rel.trim_start_matches('/');
    if base.is_empty() {
        clean_rel.to_owned()
    } else {
        format!("{base}/{clean_rel}")
    }
}

#[async_trait]
impl OpenTableCatalog for DeltaLakeConnector {
    async fn list_tables(&self) -> Result<Vec<String>, ConnectorError> {
        Ok(self.source.tables.keys().cloned().collect())
    }

    async fn list_snapshots(&self, table: &str) -> Result<Vec<SnapshotInfo>, ConnectorError> {
        let history = self.replay_history(table).await?;
        Ok(history.into_iter().map(|(info, _)| info).collect())
    }

    async fn current_snapshot_key(&self) -> Option<String> {
        let mut parts = Vec::new();
        for table in self.source.tables.keys() {
            if let Ok(versions) = self.read_log_versions(table).await
                && let Some((latest, _)) = versions.last()
            {
                parts.push(format!("{table}:v{latest}"));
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
impl SourceConnector for DeltaLakeConnector {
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
                "type": "delta_table",
                "columns": cols,
            }));
        }

        let tools = vec![
            ToolDescriptor {
                source_id: self.source.id.clone(),
                name: format!("{}__execute_sql", self.source.id),
                raw_name: "execute_sql".to_owned(),
                description: format!(
                    "Execute read-only SQL against Delta Lake source '{}' (supports role-gated version/as_of_timestamp_ms time travel)",
                    self.source.id
                ),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "sql": { "type": "string" },
                        "version": { "type": "integer", "description": "Optional Delta version for time travel" },
                        "as_of_timestamp_ms": { "type": "integer", "description": "Optional epoch-ms timestamp for time travel" }
                    },
                    "required": ["sql"]
                }),
            },
            ToolDescriptor {
                source_id: self.source.id.clone(),
                name: format!("{}__list_snapshots", self.source.id),
                raw_name: "list_snapshots".to_owned(),
                description: format!("List Delta Lake commit versions for '{}'", self.source.id),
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

                // Resolve only tables referenced by `sql` (leveraging immutable commit cache).
                let target_tables = select_referenced_tables(sql, &self.source);
                let mut providers = Vec::with_capacity(target_tables.len());
                for table in target_tables {
                    let (_, files) = self.resolve_table_files(&table, &tt).await?;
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
