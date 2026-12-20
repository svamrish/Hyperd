//! Opt-in connector extension architecture (`ConnectorExtension` + `ExtensionRegistry`).
//!
//! Keeps core `hyperd` lean: optional capabilities such as the Lakehouse extension
//! (Delta Lake + Apache Iceberg + `list_snapshots`) are only compiled when their Cargo
//! feature is enabled and only activated at runtime when explicitly opted in.

use std::sync::Arc;

use async_trait::async_trait;
use hyperd_core::config::SourceConfig;
use hyperd_engine::EngineConfig;
use serde_json::Value;

use crate::{ConnectorError, SourceConnector};

/// Metadata for an extra built-in MCP tool contributed by an activated extension.
#[derive(Debug, Clone)]
pub struct ExtensionToolDef {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

/// Pluggable extension trait for registering optional connector families and MCP tools.
#[async_trait]
pub trait ConnectorExtension: Send + Sync {
    /// Short lowercase extension identifier (e.g. `"lakehouse"`).
    fn name(&self) -> &'static str;

    /// Source `type` strings handled by this extension (e.g. `&["delta", "iceberg"]`).
    fn supported_source_types(&self) -> &'static [&'static str];

    /// Build a [`SourceConnector`] if `source.source_type` is handled by this extension.
    async fn build_connector(
        &self,
        source: &SourceConfig,
        engine_config: EngineConfig,
    ) -> Result<Option<Arc<dyn SourceConnector>>, ConnectorError>;

    /// Optional top-level MCP tools exposed only when this extension is activated.
    fn extra_mcp_tools(&self) -> Vec<ExtensionToolDef> {
        Vec::new()
    }
}

/// Runtime registry of activated [`ConnectorExtension`]s.
#[derive(Default, Clone)]
pub struct ExtensionRegistry {
    extensions: Vec<Arc<dyn ConnectorExtension>>,
}

impl ExtensionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an extension instance (deduplicated by `name()`).
    pub fn register(&mut self, ext: Arc<dyn ConnectorExtension>) {
        if !self.extensions.iter().any(|e| e.name() == ext.name()) {
            self.extensions.push(ext);
        }
    }

    /// Return `true` if an extension with `name` is currently activated.
    pub fn is_enabled(&self, name: &str) -> bool {
        self.extensions
            .iter()
            .any(|e| e.name().eq_ignore_ascii_case(name))
    }

    /// Names of all activated extensions.
    pub fn enabled_names(&self) -> Vec<&'static str> {
        self.extensions.iter().map(|e| e.name()).collect()
    }

    /// Collect all extra top-level MCP tools contributed by activated extensions.
    pub fn extra_mcp_tools(&self) -> Vec<ExtensionToolDef> {
        self.extensions
            .iter()
            .flat_map(|e| e.extra_mcp_tools())
            .collect()
    }

    /// Attempt to build a connector from any activated extension handling `source.source_type`.
    pub async fn build_connector(
        &self,
        source: &SourceConfig,
        engine_config: EngineConfig,
    ) -> Result<Option<Arc<dyn SourceConnector>>, ConnectorError> {
        for ext in &self.extensions {
            if ext
                .supported_source_types()
                .contains(&source.source_type.as_str())
            {
                return ext.build_connector(source, engine_config).await;
            }
        }
        Ok(None)
    }

    /// Activate known built-in extensions by name (e.g. `"lakehouse"`).
    /// Returns an error if a requested extension is unknown or not compiled in.
    pub fn enable_by_name(&mut self, name: &str) -> Result<(), ConnectorError> {
        match name.trim().to_lowercase().as_str() {
            "lakehouse" => {
                #[cfg(feature = "lakehouse")]
                {
                    self.register(Arc::new(LakehouseExtension));
                    Ok(())
                }
                #[cfg(not(feature = "lakehouse"))]
                {
                    Err(ConnectorError::Other(
                        "Extension 'lakehouse' was requested, but hyperd was compiled without `--features lakehouse`."
                            .to_owned(),
                    ))
                }
            }
            other => Err(ConnectorError::Other(format!(
                "Unknown extension '{other}'. Available extensions: lakehouse"
            ))),
        }
    }
}

/// Opt-in Lakehouse extension providing Delta Lake (`delta`), Apache Iceberg (`iceberg`),
/// and the `list_snapshots` MCP tool.
#[cfg(feature = "lakehouse")]
pub struct LakehouseExtension;

#[cfg(feature = "lakehouse")]
#[async_trait]
impl ConnectorExtension for LakehouseExtension {
    fn name(&self) -> &'static str {
        "lakehouse"
    }

    fn supported_source_types(&self) -> &'static [&'static str] {
        &["delta", "iceberg"]
    }

    async fn build_connector(
        &self,
        source: &SourceConfig,
        engine_config: EngineConfig,
    ) -> Result<Option<Arc<dyn SourceConnector>>, ConnectorError> {
        match source.source_type.as_str() {
            "delta" => {
                let conn =
                    crate::lakehouse::delta::DeltaLakeConnector::new(source.clone(), engine_config)
                        .await?;
                Ok(Some(Arc::new(conn)))
            }
            "iceberg" => {
                let conn =
                    crate::lakehouse::iceberg::IcebergConnector::new(source.clone(), engine_config)
                        .await?;
                Ok(Some(Arc::new(conn)))
            }
            _ => Ok(None),
        }
    }

    fn extra_mcp_tools(&self) -> Vec<ExtensionToolDef> {
        vec![ExtensionToolDef {
            name: "list_snapshots",
            description: "List historical snapshots or commit versions for a lakehouse source (Iceberg / Delta Lake), gated by allow_time_travel_roles.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "source_id": { "type": "string", "description": "Target lakehouse source ID" },
                    "table": { "type": "string", "description": "Optional table name" }
                },
                "required": ["source_id"]
            }),
        }]
    }
}
