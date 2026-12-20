//! Local filesystem and mounted network file-share (SMB/NFS) connector.
//!
//! Backed by [`ConfinedObjectStore`] for strict root-prefix confinement, symlink-escape
//! blocking, and scan-limit enforcement. Exposes `list_files`, `read_file`, and `execute_sql`
//! over Parquet, CSV, and JSON/NDJSON datasets.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use datafusion::arrow::array::{ArrayRef, StringArray};
use datafusion::arrow::csv::ReaderBuilder as CsvReaderBuilder;
use datafusion::arrow::csv::reader::Format as CsvFormat;
use datafusion::arrow::datatypes::{DataType, Field, Schema};
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::datasource::{MemTable, TableProvider};
use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use hyperd_core::auth::UserContext;
use hyperd_core::config::SourceConfig;
use hyperd_core::policy::{can_access_column, match_db_object};
use hyperd_engine::coercion::{coerce_batches, ndjson_bytes_to_batches};
use hyperd_engine::storage::ConfinedObjectStore;
use hyperd_engine::{EngineConfig, EngineError, GovernedEngine, QueryResult};
use serde_json::{Map, Value, json};

use crate::{ConnectorError, ProbeResult, SourceConnector, ToolDescriptor};

/// Governed connector for local filesystems and OS-mounted SMB/NFS file shares.
pub struct FileShareConnector {
    source: SourceConfig,
    store: ConfinedObjectStore,
    engine_config: EngineConfig,
    /// Pre-loaded DataFusion table providers for configured `source.tables` (for federation).
    loaded_tables: BTreeMap<String, Arc<dyn TableProvider>>,
}

impl FileShareConnector {
    pub fn new(source: SourceConfig, engine_config: EngineConfig) -> Result<Self, ConnectorError> {
        let storage_cfg = source.storage.as_ref().ok_or_else(|| {
            ConnectorError::Other(format!(
                "File/share source '{}' requires a `storage` configuration block",
                source.id
            ))
        })?;
        let store = ConfinedObjectStore::from_config(storage_cfg, source.scan_limits.clone())
            .map_err(|e| ConnectorError::Other(e.to_string()))?;

        let mut loaded_tables = BTreeMap::new();
        for (table_name, loc) in &source.tables {
            let local_path = store
                .resolve_local_path(&loc.location)
                .map_err(|e| ConnectorError::Other(e.to_string()))?;
            let is_hive = loc
                .partitioning
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case("hive"));
            let provider = if local_path.is_dir() {
                load_parquet_dir_as_provider(&local_path, is_hive)?
            } else {
                load_path_as_provider(&local_path, loc.format.as_deref())?
            };
            loaded_tables.insert(table_name.clone(), provider);
        }

        Ok(Self {
            source,
            store,
            engine_config,
            loaded_tables,
        })
    }
}

fn load_path_as_provider(
    path: &Path,
    format_hint: Option<&str>,
) -> Result<Arc<dyn TableProvider>, ConnectorError> {
    let ext = format_hint
        .map(str::to_lowercase)
        .or_else(|| {
            path.extension()
                .and_then(|e| e.to_str())
                .map(str::to_lowercase)
        })
        .unwrap_or_default();

    let batches: Vec<RecordBatch> = match ext.as_str() {
        "parquet" | "pq" => {
            let file = File::open(path).map_err(EngineError::Io)?;
            let reader = ParquetRecordBatchReaderBuilder::try_new(file)
                .map_err(EngineError::Parquet)?
                .build()
                .map_err(EngineError::Parquet)?;
            let mut out = Vec::new();
            for b in reader {
                out.push(b.map_err(EngineError::Arrow)?);
            }
            coerce_batches(out)?
        }
        "csv" => {
            let mut schema_file = File::open(path).map_err(EngineError::Io)?;
            let (schema, _) = CsvFormat::default()
                .with_header(true)
                .infer_schema(&mut schema_file, Some(1000))
                .map_err(EngineError::Arrow)?;
            let data_file = File::open(path).map_err(EngineError::Io)?;
            let reader = CsvReaderBuilder::new(Arc::new(schema))
                .with_header(true)
                .build(data_file)
                .map_err(EngineError::Arrow)?;
            let mut out = Vec::new();
            for b in reader {
                out.push(b.map_err(EngineError::Arrow)?);
            }
            coerce_batches(out)?
        }
        "json" | "jsonl" | "ndjson" => {
            let bytes = std::fs::read(path).map_err(EngineError::Io)?;
            // Support either a JSON array or NDJSON lines.
            let trimmed = bytes.iter().position(|b| !b.is_ascii_whitespace());
            if trimmed.is_some_and(|i| bytes[i] == b'[') {
                let rows: Vec<Value> = serde_json::from_slice(&bytes)
                    .map_err(|e| EngineError::Serialization(e.to_string()))?;
                hyperd_engine::coercion::json_rows_to_batches(&rows)?
            } else {
                ndjson_bytes_to_batches(&bytes)?
            }
        }
        other => {
            return Err(ConnectorError::Other(format!(
                "Unsupported structured file format '{other}' for '{}'",
                path.display()
            )));
        }
    };

    let schema = batches
        .first()
        .map(RecordBatch::schema)
        .ok_or_else(|| ConnectorError::Other(format!("Dataset '{}' is empty", path.display())))?;
    let mem = MemTable::try_new(schema, vec![batches]).map_err(EngineError::DataFusion)?;
    Ok(Arc::new(mem))
}

/// Recursively load a directory of Parquet files (with optional Hive `key=value/` partition
/// columns appended to each batch) into a DataFusion [`MemTable`].
fn load_parquet_dir_as_provider(
    dir: &Path,
    hive_partitioning: bool,
) -> Result<Arc<dyn TableProvider>, ConnectorError> {
    let mut files = Vec::new();
    collect_parquet_files(dir, &mut files)?;
    files.sort();

    if files.is_empty() {
        return Err(ConnectorError::Other(format!(
            "No Parquet files found in directory '{}'",
            dir.display()
        )));
    }

    let mut all_batches = Vec::new();
    for file_path in &files {
        let part_kv: Vec<(String, String)> = if hive_partitioning {
            extract_hive_partitions(dir, file_path)
        } else {
            Vec::new()
        };
        let file = File::open(file_path).map_err(EngineError::Io)?;
        let reader = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(EngineError::Parquet)?
            .build()
            .map_err(EngineError::Parquet)?;
        for batch_res in reader {
            let batch = batch_res.map_err(EngineError::Arrow)?;
            let batch = if part_kv.is_empty() {
                batch
            } else {
                append_partition_columns(batch, &part_kv)?
            };
            all_batches.push(batch);
        }
    }

    let coerced = coerce_batches(all_batches)?;
    let schema = coerced.first().map(RecordBatch::schema).ok_or_else(|| {
        ConnectorError::Other(format!("Parquet dir '{}' is empty", dir.display()))
    })?;
    let mem = MemTable::try_new(schema, vec![coerced]).map_err(EngineError::DataFusion)?;
    Ok(Arc::new(mem))
}

fn collect_parquet_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), ConnectorError> {
    for entry in std::fs::read_dir(dir).map_err(EngineError::Io)? {
        let entry = entry.map_err(EngineError::Io)?;
        let path = entry.path();
        if path.is_dir() {
            collect_parquet_files(&path, out)?;
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("parquet") || e.eq_ignore_ascii_case("pq"))
        {
            out.push(path);
        }
    }
    Ok(())
}

fn extract_hive_partitions(root: &Path, file: &Path) -> Vec<(String, String)> {
    let Ok(rel) = file.strip_prefix(root) else {
        return Vec::new();
    };
    let Some(parent) = rel.parent() else {
        return Vec::new();
    };
    parent
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .filter_map(|seg| seg.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

fn append_partition_columns(
    batch: RecordBatch,
    part_kv: &[(String, String)],
) -> Result<RecordBatch, ConnectorError> {
    let num_rows = batch.num_rows();
    let mut fields: Vec<Arc<Field>> = batch.schema().fields().iter().cloned().collect();
    let mut cols: Vec<ArrayRef> = batch.columns().to_vec();
    for (k, v) in part_kv {
        if batch.schema().index_of(k).is_ok() {
            continue;
        }
        fields.push(Arc::new(Field::new(k, DataType::Utf8, false)));
        let arr: ArrayRef = Arc::new(StringArray::from(vec![v.as_str(); num_rows]));
        cols.push(arr);
    }
    let schema = Arc::new(Schema::new(fields));
    Ok(RecordBatch::try_new(schema, cols).map_err(EngineError::Arrow)?)
}

#[async_trait]
impl SourceConnector for FileShareConnector {
    async fn probe(&self) -> Result<ProbeResult, ConnectorError> {
        let mut schema_rows = Vec::new();
        for (name, provider) in &self.loaded_tables {
            let cols: Vec<Value> = provider
                .schema()
                .fields()
                .iter()
                .map(|f| json!({ "name": f.name(), "type": format!("{}", f.data_type()) }))
                .collect();
            schema_rows.push(json!({
                "name": name,
                "type": "file_table",
                "columns": cols,
            }));
        }

        let tools = vec![
            ToolDescriptor {
                source_id: self.source.id.clone(),
                name: format!("{}__list_files", self.source.id),
                raw_name: "list_files".to_owned(),
                description: format!(
                    "List files in '{}' under strict root-prefix confinement",
                    self.source.id
                ),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "prefix": { "type": "string", "description": "Optional relative directory prefix" }
                    }
                }),
            },
            ToolDescriptor {
                source_id: self.source.id.clone(),
                name: format!("{}__read_file", self.source.id),
                raw_name: "read_file".to_owned(),
                description: format!("Read a governed file from '{}'", self.source.id),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Relative path within the storage root" },
                        "max_bytes": { "type": "integer", "description": "Optional maximum bytes to read" }
                    },
                    "required": ["path"]
                }),
            },
            ToolDescriptor {
                source_id: self.source.id.clone(),
                name: format!("{}__execute_sql", self.source.id),
                raw_name: "execute_sql".to_owned(),
                description: format!(
                    "Execute read-only SQL against structured tables in '{}'",
                    self.source.id
                ),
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
            "list_files" => {
                let prefix = arguments.get("prefix").and_then(Value::as_str);
                let entries = self
                    .store
                    .list_files(prefix)
                    .await
                    .map_err(|e| ConnectorError::Other(e.to_string()))?;
                let rows: Vec<Value> = entries
                    .into_iter()
                    .filter_map(|e| serde_json::to_value(e).ok())
                    .collect();
                let total_rows = rows.len();
                Ok(QueryResult {
                    rows,
                    total_rows,
                    truncated: false,
                })
            }
            "read_file" => {
                let path = arguments
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ConnectorError::InvalidArguments(
                            "Missing 'path' string argument".to_owned(),
                        )
                    })?;
                let max_bytes = arguments
                    .get("max_bytes")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let bytes = self
                    .store
                    .read_bytes(path, max_bytes)
                    .await
                    .map_err(|e| ConnectorError::Other(e.to_string()))?;
                let size_bytes = bytes.len();
                let row = match String::from_utf8(bytes) {
                    Ok(content) => json!({
                        "path": path,
                        "size_bytes": size_bytes,
                        "encoding": "utf-8",
                        "content": content,
                    }),
                    Err(_) => json!({
                        "path": path,
                        "size_bytes": size_bytes,
                        "encoding": "binary",
                        "content": null,
                    }),
                };
                Ok(QueryResult {
                    rows: vec![row],
                    total_rows: 1,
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

                let mut engine = GovernedEngine::new(user.clone(), self.engine_config.clone())?;
                for (table_name, provider) in &self.loaded_tables {
                    let policy = self.source.policies.get(table_name);
                    let allowed_cols: Option<BTreeSet<String>> =
                        match_db_object(&self.source, table_name)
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
            other => Err(ConnectorError::UnsupportedTool {
                source_id: self.source.id.clone(),
                tool: other.to_owned(),
            }),
        }
    }

    fn table_providers(&self) -> BTreeMap<String, Arc<dyn TableProvider>> {
        self.loaded_tables.clone()
    }
}
