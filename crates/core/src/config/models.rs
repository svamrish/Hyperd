use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::{ConfigError, Secret};

/// SQL dialect used to parse queries for a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SqlDialect {
    Generic,
    Postgres,
    Mysql,
    Mssql,
    Sqlite,
    Duckdb,
}

fn default_column_type() -> String {
    "text".to_owned()
}

fn default_object_type() -> String {
    "table".to_owned()
}

fn default_method() -> String {
    "GET".to_owned()
}

fn default_timeout_sec() -> f64 {
    10.0
}

fn default_true() -> bool {
    true
}

/// Row-level security and column redaction policy for a table/dataset.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TablePolicy {
    #[serde(default)]
    pub row_filter_column: Option<String>,
    #[serde(default)]
    pub row_filter_claim: Option<String>,
    #[serde(default)]
    pub masked_columns: BTreeMap<String, Vec<String>>,
}

/// Column definition in a static database schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnConfig {
    pub name: String,
    #[serde(rename = "type", default = "default_column_type")]
    pub r#type: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub allowed_roles: Option<Vec<String>>,
}

/// Table or view definition in a static database schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbObjectConfig {
    pub name: String,
    #[serde(rename = "schema", alias = "schema_name", default)]
    pub schema: Option<String>,
    #[serde(rename = "type", default = "default_object_type")]
    pub r#type: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub allowed_roles: Option<Vec<String>>,
    #[serde(default)]
    pub columns: Vec<ColumnConfig>,
}

/// Database-level governance and optional static schema.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbConfig {
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub default_schema: Option<String>,
    #[serde(default)]
    pub allowed_roles: Vec<String>,
    #[serde(default)]
    pub objects: Vec<DbObjectConfig>,
}

impl DbConfig {
    /// `true` when objects are defined and every object declares its columns.
    pub fn has_static_schema(&self) -> bool {
        !self.objects.is_empty() && self.objects.iter().all(|obj| !obj.columns.is_empty())
    }
}

/// Object storage settings for file, share, and lakehouse sources.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub root_uri: String,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub access_key_id: Option<Secret>,
    #[serde(default)]
    pub secret_access_key: Option<Secret>,
    #[serde(default)]
    pub allowed_prefixes: Vec<String>,
    #[serde(default)]
    pub allow_anonymous: bool,
}

/// Location of a logical table inside a storage root.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableLocationConfig {
    pub location: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub partitioning: Option<String>,
}

/// Lakehouse catalog settings (Iceberg REST/Glue/HMS/SQL/Nessie/Polaris).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogConfig {
    #[serde(rename = "type")]
    pub r#type: String,
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub token: Option<Secret>,
    #[serde(default)]
    pub warehouse: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
}

/// Resource guardrails for file and lakehouse scans.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanLimitsConfig {
    #[serde(default)]
    pub max_files_per_scan: Option<u64>,
    #[serde(default)]
    pub max_rows_scanned: Option<u64>,
    #[serde(default)]
    pub max_bytes_scanned: Option<u64>,
    #[serde(default)]
    pub metadata_cache_ttl_sec: Option<f64>,
}

/// A single governed data source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub source_type: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default = "default_method")]
    pub method: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default = "default_timeout_sec")]
    pub timeout_sec: f64,
    #[serde(default)]
    pub persistent_session: bool,
    #[serde(default = "default_true")]
    pub cache_schema: bool,
    #[serde(default)]
    pub db_config: Option<String>,
    #[serde(default)]
    pub db_schema: Option<DbConfig>,
    #[serde(default)]
    pub allowed_roles: Vec<String>,
    #[serde(default)]
    pub allowed_objects: Vec<String>,
    #[serde(default)]
    pub allow_tools: Option<Vec<String>>,
    #[serde(default)]
    pub block_tools: Vec<String>,
    #[serde(default)]
    pub tool_permissions: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub policies: BTreeMap<String, TablePolicy>,
    #[serde(default)]
    pub sql_dialect: Option<SqlDialect>,
    #[serde(default)]
    pub storage: Option<StorageConfig>,
    #[serde(default)]
    pub catalog: Option<CatalogConfig>,
    #[serde(default)]
    pub scan_limits: Option<ScanLimitsConfig>,
    #[serde(default)]
    pub tables: BTreeMap<String, TableLocationConfig>,
    #[serde(default)]
    pub allow_time_travel_roles: Vec<String>,
}

impl SourceConfig {
    /// Minimal source with the given id and type; all other fields take defaults.
    pub fn new(id: impl Into<String>, source_type: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: None,
            source_type: source_type.into(),
            url: None,
            base_url: None,
            endpoint: None,
            method: default_method(),
            command: None,
            args: Vec::new(),
            timeout_sec: default_timeout_sec(),
            persistent_session: false,
            cache_schema: true,
            db_config: None,
            db_schema: None,
            allowed_roles: Vec::new(),
            allowed_objects: Vec::new(),
            allow_tools: None,
            block_tools: Vec::new(),
            tool_permissions: BTreeMap::new(),
            policies: BTreeMap::new(),
            sql_dialect: None,
            storage: None,
            catalog: None,
            scan_limits: None,
            tables: BTreeMap::new(),
            allow_time_travel_roles: Vec::new(),
        }
    }

    /// Validate a single source identifier and basic invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.id.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "Source id must not be empty.".to_owned(),
            ));
        }
        if self.id.contains("__") {
            return Err(ConfigError::Invalid(format!(
                "Source id '{}' must not contain '__' (reserved tool name separator).",
                self.id
            )));
        }
        if self.source_type.trim().is_empty() {
            return Err(ConfigError::Invalid(format!(
                "Source '{}' must have a non-empty type.",
                self.id
            )));
        }
        Ok(())
    }
}

/// Top-level `connections.yaml` document (input format for [`crate::config::ConfigStore`]).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionsFile {
    /// Optional runtime extensions to activate (e.g. `["lakehouse"]`).
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub sources: Vec<SourceConfig>,
}

impl ConnectionsFile {
    /// Validate source identifiers: non-empty, unique, and free of the `__` tool separator.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut seen = BTreeSet::new();
        for src in &self.sources {
            src.validate()?;
            if !seen.insert(src.id.as_str()) {
                return Err(ConfigError::Invalid(format!(
                    "Duplicate source id '{}'.",
                    src.id
                )));
            }
        }
        Ok(())
    }
}
