//! Local filesystem and mounted network file-share (SMB/NFS) connector.
//!
//! Backed by [`ConfinedObjectStore`] for strict root-prefix confinement, symlink-escape
//! blocking, and scan-limit enforcement. Exposes `list_files`, `read_file`, and `execute_sql`
//! over Parquet (lazy DataFusion [`ListingTable`] with footer-only startup schema and Hive
//! partition/row-group pruning), CSV, and JSON/NDJSON datasets.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use datafusion::arrow::csv::ReaderBuilder as CsvReaderBuilder;
use datafusion::arrow::csv::reader::Format as CsvFormat;
use datafusion::arrow::datatypes::DataType;
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::datasource::file_format::parquet::ParquetFormat;
use datafusion::datasource::listing::{
    ListingOptions, ListingTable, ListingTableConfig, ListingTableUrl,
};
use datafusion::datasource::{MemTable, TableProvider};
use datafusion::execution::object_store::ObjectStoreUrl;
use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use hyperd_core::auth::UserContext;
use hyperd_core::config::SourceConfig;
use hyperd_core::policy::{can_access_column, match_db_object};
use hyperd_engine::coercion::{coerce_batches, ndjson_bytes_to_batches};
use hyperd_engine::storage::ConfinedObjectStore;
use hyperd_engine::{EngineConfig, EngineError, GovernedEngine, QueryResult};
use object_store::ObjectStore;
use serde_json::{Map, Value, json};

use crate::{ConnectorError, ProbeResult, SourceConnector, ToolDescriptor};

/// Governed connector for local filesystems and OS-mounted SMB/NFS file shares.
pub struct FileShareConnector {
    source: SourceConfig,
    store: ConfinedObjectStore,
    store_url: ObjectStoreUrl,
    engine_config: EngineConfig,
    /// DataFusion table providers for configured `source.tables` (lazy `ListingTable` for
    /// Parquet/Hive, `MemTable` for CSV/JSON/NDJSON).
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

        let host = sanitize_url_host(&source.id);
        let store_url = ObjectStoreUrl::parse(format!("hyperd-confined://{host}/"))
            .map_err(|e| ConnectorError::Other(format!("Invalid confined store URL: {e}")))?;

        let mut loaded_tables = BTreeMap::new();
        for (table_name, loc) in &source.tables {
            let local_path = store
                .resolve_local_path(&loc.location)
                .map_err(|e| ConnectorError::Other(e.to_string()))?;
            let is_hive = loc
                .partitioning
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case("hive"));
            let rel_clean = loc.location.replace('\\', "/");
            let rel_trimmed = rel_clean.trim_matches('/');

            let provider = if local_path.is_dir() {
                build_lazy_parquet_dir_provider(&local_path, &host, rel_trimmed, is_hive)?
            } else if is_parquet_path(&local_path, loc.format.as_deref()) {
                build_lazy_parquet_file_provider(&local_path, &host, rel_trimmed)?
            } else {
                load_text_path_as_provider(&local_path, loc.format.as_deref())?
            };
            loaded_tables.insert(table_name.clone(), provider);
        }

        Ok(Self {
            source,
            store,
            store_url,
            engine_config,
            loaded_tables,
        })
    }
}

fn sanitize_url_host(source_id: &str) -> String {
    let mut out = String::with_capacity(source_id.len());
    for ch in source_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "source".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn is_parquet_path(path: &Path, format_hint: Option<&str>) -> bool {
    let ext = format_hint
        .map(str::to_lowercase)
        .or_else(|| {
            path.extension()
                .and_then(|e| e.to_str())
                .map(str::to_lowercase)
        })
        .unwrap_or_default();
    matches!(ext.as_str(), "parquet" | "pq")
}

/// Build a lazy DataFusion [`ListingTable`] over a single Parquet file (reads only the footer
/// at startup for schema discovery; zero row data loaded into RAM).
fn build_lazy_parquet_file_provider(
    local_path: &Path,
    host: &str,
    rel_path: &str,
) -> Result<Arc<dyn TableProvider>, ConnectorError> {
    let file = File::open(local_path).map_err(EngineError::Io)?;
    let schema = ParquetRecordBatchReaderBuilder::try_new(file)
        .map_err(EngineError::Parquet)?
        .schema()
        .clone();

    let ext = local_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{e}"))
        .unwrap_or_else(|| ".parquet".to_owned());

    let table_url = ListingTableUrl::parse(format!("hyperd-confined://{host}/{rel_path}"))
        .map_err(EngineError::DataFusion)?;
    let opts = ListingOptions::new(Arc::new(ParquetFormat::default())).with_file_extension(ext);
    let cfg = ListingTableConfig::new(table_url)
        .with_listing_options(opts)
        .with_schema(schema);
    let table = ListingTable::try_new(cfg).map_err(EngineError::DataFusion)?;
    Ok(Arc::new(table))
}

/// Build a lazy DataFusion [`ListingTable`] over a directory of Parquet files (with optional
/// Hive `key=value/` partition columns). Reads only the first Parquet footer at startup.
fn build_lazy_parquet_dir_provider(
    dir: &Path,
    host: &str,
    rel_dir: &str,
    hive_partitioning: bool,
) -> Result<Arc<dyn TableProvider>, ConnectorError> {
    let mut files = Vec::new();
    collect_parquet_files(dir, &mut files)?;
    files.sort();

    let first_file = files.first().ok_or_else(|| {
        ConnectorError::Other(format!(
            "No Parquet files found in directory '{}'",
            dir.display()
        ))
    })?;

    let file = File::open(first_file).map_err(EngineError::Io)?;
    let schema = ParquetRecordBatchReaderBuilder::try_new(file)
        .map_err(EngineError::Parquet)?
        .schema()
        .clone();

    let mut opts =
        ListingOptions::new(Arc::new(ParquetFormat::default())).with_file_extension(".parquet");
    if hive_partitioning {
        let part_cols: Vec<(String, DataType)> = extract_hive_partitions(dir, first_file)
            .into_iter()
            .filter(|(k, _)| schema.index_of(k).is_err())
            .map(|(k, _)| (k, DataType::Utf8))
            .collect();
        if !part_cols.is_empty() {
            opts = opts.with_table_partition_cols(part_cols);
        }
    }

    let url_str = if rel_dir.is_empty() {
        format!("hyperd-confined://{host}/")
    } else {
        format!("hyperd-confined://{host}/{rel_dir}/")
    };
    let table_url = ListingTableUrl::parse(url_str).map_err(EngineError::DataFusion)?;
    let cfg = ListingTableConfig::new(table_url)
        .with_listing_options(opts)
        .with_schema(schema);
    let table = ListingTable::try_new(cfg).map_err(EngineError::DataFusion)?;
    Ok(Arc::new(table))
}

/// Load untyped text formats (CSV, JSON, NDJSON) into a coerced [`MemTable`].
fn load_text_path_as_provider(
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
                engine.register_object_store(&self.store_url, self.store.inner_store());

                let referenced: BTreeSet<String> =
                    hyperd_core::policy::extract_referenced_objects(sql, self.source.sql_dialect)
                        .unwrap_or_default()
                        .into_iter()
                        .collect();

                for (table_name, provider) in &self.loaded_tables {
                    if !referenced.is_empty() && !referenced.contains(&table_name.to_lowercase()) {
                        continue;
                    }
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

    fn object_store_registration(&self) -> Option<(ObjectStoreUrl, Arc<dyn ObjectStore>)> {
        Some((self.store_url.clone(), self.store.inner_store()))
    }
}
