//! Feature-gated source connectors for `hyperd`.
//!
//! Includes [`FileShareConnector`] (`files`), [`RestConnector`] (`rest`),
//! [`SqlConnector`] (`db-sqlite` / `db-postgres`), [`McpUpstreamConnector`] (`mcp-upstream`),
//! and [`MemoryConnector`] for in-memory/test datasets.

pub mod extension;
#[cfg(feature = "files")]
pub mod files;
#[cfg(feature = "lakehouse")]
pub mod lakehouse;
#[cfg(feature = "mcp-upstream")]
pub mod mcp_upstream;
#[cfg(feature = "rest")]
pub mod rest;
#[cfg(any(feature = "db-sqlite", feature = "db-postgres"))]
pub mod sql;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::datasource::{MemTable, TableProvider};
use datafusion::execution::object_store::ObjectStoreUrl;
use hyperd_core::auth::UserContext;
use hyperd_core::config::SourceConfig;
use hyperd_core::policy::{can_access_column, match_db_object};
use hyperd_engine::coercion::coerce_batches;
use hyperd_engine::{EngineConfig, EngineError, GovernedEngine, QueryResult};
use object_store::ObjectStore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

#[cfg(feature = "lakehouse")]
pub use extension::LakehouseExtension;
pub use extension::{ConnectorExtension, ExtensionRegistry, ExtensionToolDef};

/// Crate identifier for workspace diagnostics.
pub const CRATE_NAME: &str = "hyperd-connectors";

/// Descriptor for a tool discovered on a source connector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDescriptor {
    pub source_id: String,
    pub name: String,
    pub raw_name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Output of probing a connector during startup.
#[derive(Debug, Clone, Default)]
pub struct ProbeResult {
    pub tools: Vec<ToolDescriptor>,
    pub cached_schema: Option<Vec<Value>>,
}

/// Errors returned by [`SourceConnector`] implementations.
#[derive(Debug, Error)]
pub enum ConnectorError {
    #[error("Connector '{source_id}' probe failed: {message}")]
    ProbeFailed { source_id: String, message: String },
    #[error("Unsupported tool '{tool}' on source '{source_id}'")]
    UnsupportedTool { source_id: String, tool: String },
    #[error("Invalid tool arguments: {0}")]
    InvalidArguments(String),
    #[error(transparent)]
    Engine(#[from] EngineError),
    #[error("{0}")]
    Other(String),
}

/// Extensible async interface implemented by every data source connector.
#[async_trait]
pub trait SourceConnector: Send + Sync {
    /// Discover available tools and optional cached schema metadata.
    async fn probe(&self) -> Result<ProbeResult, ConnectorError>;

    /// Execute a raw (unprefixed) tool on this source on behalf of `user`.
    async fn call_tool(
        &self,
        raw_name: &str,
        arguments: &Map<String, Value>,
        user: &UserContext,
    ) -> Result<QueryResult, ConnectorError>;

    /// Optional DataFusion [`TableProvider`]s exposed by this source for federated SQL queries.
    fn table_providers(&self) -> BTreeMap<String, Arc<dyn TableProvider>> {
        BTreeMap::new()
    }

    /// Optional confined `(ObjectStoreUrl, Arc<dyn ObjectStore>)` pair to register on a
    /// per-request [`GovernedEngine`] when scanning lazy `ListingTable` providers.
    fn object_store_registration(&self) -> Option<(ObjectStoreUrl, Arc<dyn ObjectStore>)> {
        None
    }

    /// Whether this connector maintains a persistent upstream session.
    fn is_persistent(&self) -> bool {
        false
    }

    /// Optional snapshot/version fingerprint for snapshot-aware result caching.
    /// Lakehouse connectors (Delta, Iceberg) return their latest version/snapshot IDs so new
    /// commits bypass stale TTL cache entries.
    async fn snapshot_key(&self) -> Option<String> {
        None
    }

    /// Release underlying connections/resources cleanly.
    async fn close(&self) -> Result<(), ConnectorError> {
        Ok(())
    }
}

/// Instantiate the core built-in connector matching `source.source_type`, if supported.
/// Optional extension connectors (such as `delta` / `iceberg`) are resolved via
/// [`build_connector_with_extensions`].
pub async fn build_connector(
    source: &SourceConfig,
    engine_config: EngineConfig,
) -> Result<Option<Arc<dyn SourceConnector>>, ConnectorError> {
    build_connector_with_extensions(source, engine_config, &ExtensionRegistry::new()).await
}

/// Instantiate a connector matching `source.source_type` using core connectors first,
/// then any activated [`ConnectorExtension`]s in `extensions`.
pub async fn build_connector_with_extensions(
    source: &SourceConfig,
    engine_config: EngineConfig,
    extensions: &ExtensionRegistry,
) -> Result<Option<Arc<dyn SourceConnector>>, ConnectorError> {
    match source.source_type.as_str() {
        #[cfg(feature = "files")]
        "files" | "filesystem" | "share" | "parquet" => {
            let conn = files::FileShareConnector::new(source.clone(), engine_config)?;
            Ok(Some(Arc::new(conn)))
        }
        #[cfg(feature = "rest")]
        "rest" => {
            let conn = rest::RestConnector::new(source.clone(), engine_config)?;
            Ok(Some(Arc::new(conn)))
        }
        #[cfg(feature = "db-sqlite")]
        "sqlite" => {
            let conn = sql::SqlConnector::connect(source.clone(), engine_config).await?;
            Ok(Some(Arc::new(conn)))
        }
        #[cfg(feature = "db-postgres")]
        "postgres" | "postgresql" => {
            let conn = sql::SqlConnector::connect(source.clone(), engine_config).await?;
            Ok(Some(Arc::new(conn)))
        }
        #[cfg(feature = "mcp-upstream")]
        "mcp_stdio" | "mcp_http" | "dbhub" => {
            let conn = mcp_upstream::McpUpstreamConnector::new(source.clone())?;
            Ok(Some(Arc::new(conn)))
        }
        other => {
            if let Some(ext_conn) = extensions.build_connector(source, engine_config).await? {
                return Ok(Some(ext_conn));
            }
            if matches!(other, "delta" | "iceberg") {
                return Err(ConnectorError::Other(format!(
                    "Source '{}' uses type '{other}', which requires activating the 'lakehouse' extension (`--enable lakehouse` or `extensions: [lakehouse]`)",
                    source.id
                )));
            }
            Ok(None)
        }
    }
}

/// In-memory governed connector backed by DataFusion [`MemTable`]s.
/// Useful for unit/integration testing and static datasets.
pub struct MemoryConnector {
    source: SourceConfig,
    tables: BTreeMap<String, Arc<dyn TableProvider>>,
    engine_config: EngineConfig,
}

impl MemoryConnector {
    pub fn new(source: SourceConfig) -> Self {
        Self {
            source,
            tables: BTreeMap::new(),
            engine_config: EngineConfig::default(),
        }
    }

    pub fn with_engine_config(mut self, config: EngineConfig) -> Self {
        self.engine_config = config;
        self
    }

    /// Add an Arrow table under `table_name`.
    pub fn add_batches(
        mut self,
        table_name: impl Into<String>,
        batches: Vec<RecordBatch>,
    ) -> Result<Self, EngineError> {
        let coerced = coerce_batches(batches)?;
        let schema = coerced.first().map(RecordBatch::schema).ok_or_else(|| {
            EngineError::Serialization("Cannot add empty batches without schema".to_owned())
        })?;
        let mem = Arc::new(MemTable::try_new(schema, vec![coerced])?);
        self.tables.insert(table_name.into(), mem);
        Ok(self)
    }

    /// Add JSON rows under `table_name`.
    pub fn add_json_rows(
        self,
        table_name: impl Into<String>,
        rows: &[Value],
    ) -> Result<Self, EngineError> {
        let batches = hyperd_engine::coercion::json_rows_to_batches(rows)?;
        self.add_batches(table_name, batches)
    }
}

#[async_trait]
impl SourceConnector for MemoryConnector {
    async fn probe(&self) -> Result<ProbeResult, ConnectorError> {
        let mut schema_rows = Vec::new();
        for (name, provider) in &self.tables {
            let cols: Vec<Value> = provider
                .schema()
                .fields()
                .iter()
                .map(|f| json!({ "name": f.name(), "type": format!("{}", f.data_type()) }))
                .collect();
            schema_rows.push(json!({
                "name": name,
                "type": "table",
                "columns": cols,
            }));
        }

        let tools = vec![ToolDescriptor {
            source_id: self.source.id.clone(),
            name: format!("{}__execute_sql", self.source.id),
            raw_name: "execute_sql".to_owned(),
            description: format!("Execute read-only SQL against {}", self.source.id),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sql": { "type": "string", "description": "Read-only SQL SELECT query" }
                },
                "required": ["sql"]
            }),
        }];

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
        if raw_name != "execute_sql" {
            return Err(ConnectorError::UnsupportedTool {
                source_id: self.source.id.clone(),
                tool: raw_name.to_owned(),
            });
        }
        let sql = arguments
            .get("sql")
            .or_else(|| arguments.get("query"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ConnectorError::InvalidArguments("Missing 'sql' string argument".to_owned())
            })?;

        let mut engine = GovernedEngine::new(user.clone(), self.engine_config.clone())?;
        for (table_name, provider) in &self.tables {
            let policy = self.source.policies.get(table_name);
            let allowed_cols: Option<BTreeSet<String>> = match_db_object(&self.source, table_name)
                .filter(|obj| !obj.columns.is_empty())
                .map(|obj| {
                    obj.columns
                        .iter()
                        .filter(|col| can_access_column(&self.source, obj, col, user))
                        .map(|col| col.name.clone())
                        .collect()
                });
            engine.register_provider(
                table_name,
                Arc::clone(provider),
                policy,
                allowed_cols.as_ref(),
            )?;
        }

        Ok(engine.execute_json(sql).await?)
    }

    fn table_providers(&self) -> BTreeMap<String, Arc<dyn TableProvider>> {
        self.tables.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_name_matches_package() {
        assert_eq!(CRATE_NAME, env!("CARGO_PKG_NAME"));
        assert_eq!(hyperd_core::CRATE_NAME, "hyperd-core");
        assert_eq!(hyperd_engine::CRATE_NAME, "hyperd-engine");
    }
}
