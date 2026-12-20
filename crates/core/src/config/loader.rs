use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_yaml_ng::{Mapping, Value};
use thiserror::Error;

use crate::config::{ConnectionsFile, expand_env_vars};

/// Fields copied from a linked `db_config` file into a source entry when absent.
const DB_CONNECTION_FIELDS: &[&str] = &[
    "name",
    "type",
    "url",
    "base_url",
    "endpoint",
    "method",
    "command",
    "args",
    "timeout_sec",
    "persistent_session",
    "cache_schema",
    "allowed_roles",
    "allowed_objects",
    "allow_tools",
    "block_tools",
    "tool_permissions",
    "policies",
    "sql_dialect",
    "storage",
    "catalog",
    "scan_limits",
    "tables",
    "allow_time_travel_roles",
];

/// Fields from a linked `db_config` file used to build `db_schema`.
const DB_SCHEMA_FIELDS: &[&str] = &["database", "default_schema", "allowed_roles", "objects"];

/// Errors produced while loading configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Failed to read config file '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("Failed to parse YAML in '{path}': {source}")]
    Yaml {
        path: PathBuf,
        #[source]
        source: serde_yaml_ng::Error,
    },
    #[error("Missing required environment variable referenced in config: {0}")]
    MissingEnvVar(String),
    #[error("Invalid db_config at '{path}': {reason}")]
    InvalidDbConfig { path: PathBuf, reason: String },
    #[error("Invalid configuration: {0}")]
    Invalid(String),
}

/// Loads and validates a [`ConnectionsFile`] from YAML with `${VAR}` expansion and
/// `db_config` merging.
#[derive(Debug, Clone)]
pub struct ConfigLoader {
    path: PathBuf,
    env: Option<HashMap<String, String>>,
}

impl ConfigLoader {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            env: None,
        }
    }

    /// Use an explicit environment map instead of the process environment.
    pub fn with_env(mut self, env: HashMap<String, String>) -> Self {
        self.env = Some(env);
        self
    }

    fn lookup(&self, name: &str) -> Option<String> {
        match &self.env {
            Some(map) => map.get(name).cloned(),
            None => std::env::var(name).ok(),
        }
    }

    fn read_yaml(&self, path: &Path) -> Result<Value, ConfigError> {
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let raw: Value = serde_yaml_ng::from_str(&text).map_err(|source| ConfigError::Yaml {
            path: path.to_path_buf(),
            source,
        })?;
        expand_env_vars(raw, &|name| self.lookup(name))
    }

    pub fn load(&self) -> Result<ConnectionsFile, ConfigError> {
        let raw = self.read_yaml(&self.path)?;
        let base_dir = self
            .path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        self.finalize_value(raw, &base_dir, &self.path)
    }

    /// Parse and validate a [`ConnectionsFile`] from a YAML string (treating YAML as an input
    /// rather than requiring a file on disk). Also accepts valid JSON since JSON is a YAML subset.
    pub fn from_yaml_str(
        yaml: &str,
        base_dir: Option<&Path>,
        env: Option<HashMap<String, String>>,
    ) -> Result<ConnectionsFile, ConfigError> {
        let label = PathBuf::from("<inline-yaml>");
        let mut loader = Self::new(&label);
        if let Some(e) = env {
            loader = loader.with_env(e);
        }
        let raw: Value = serde_yaml_ng::from_str(yaml).map_err(|source| ConfigError::Yaml {
            path: label.clone(),
            source,
        })?;
        let expanded = expand_env_vars(raw, &|name| loader.lookup(name))?;
        loader.finalize_value(expanded, base_dir.unwrap_or_else(|| Path::new(".")), &label)
    }

    /// Parse and validate a [`ConnectionsFile`] from a JSON string.
    pub fn from_json_str(
        json_str: &str,
        base_dir: Option<&Path>,
        env: Option<HashMap<String, String>>,
    ) -> Result<ConnectionsFile, ConfigError> {
        Self::from_yaml_str(json_str, base_dir, env)
    }

    fn finalize_value(
        &self,
        mut raw: Value,
        base_dir: &Path,
        label_path: &Path,
    ) -> Result<ConnectionsFile, ConfigError> {
        if let Value::Mapping(root) = &mut raw
            && let Some(Value::Sequence(sources)) = root.get_mut("sources")
        {
            for entry in sources.iter_mut() {
                if let Value::Mapping(map) = entry {
                    let db_config = match map.get("db_config") {
                        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
                        _ => None,
                    };
                    if let Some(db_ref) = db_config {
                        self.merge_db_config(map, &db_ref, base_dir)?;
                    }
                }
            }
        }

        let file: ConnectionsFile =
            serde_yaml_ng::from_value(raw).map_err(|source| ConfigError::Yaml {
                path: label_path.to_path_buf(),
                source,
            })?;
        file.validate()?;
        Ok(file)
    }

    fn merge_db_config(
        &self,
        entry: &mut Mapping,
        db_ref: &str,
        base_dir: &Path,
    ) -> Result<(), ConfigError> {
        let mut db_path = PathBuf::from(db_ref);
        if !db_path.is_absolute() {
            db_path = base_dir.join(db_path);
        }

        let db_raw = match self.read_yaml(&db_path)? {
            Value::Null => Mapping::new(),
            Value::Mapping(m) => m,
            _ => {
                return Err(ConfigError::InvalidDbConfig {
                    path: db_path,
                    reason: "DB config must be a YAML mapping.".to_owned(),
                });
            }
        };

        for field in DB_CONNECTION_FIELDS {
            if !entry.contains_key(*field)
                && let Some(val) = db_raw.get(*field)
            {
                entry.insert(Value::String((*field).to_owned()), val.clone());
            }
        }

        if !entry.contains_key("db_schema") {
            let mut schema = Mapping::new();
            for field in DB_SCHEMA_FIELDS {
                if let Some(val) = db_raw.get(*field) {
                    schema.insert(Value::String((*field).to_owned()), val.clone());
                }
            }
            entry.insert(
                Value::String("db_schema".to_owned()),
                Value::Mapping(schema),
            );
        }

        Ok(())
    }
}
