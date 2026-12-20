use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use datafusion::arrow::datatypes::{DataType, Field, Schema};
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::common::DataFusionError;
use datafusion::datasource::{MemTable, TableProvider};
use datafusion::execution::SendableRecordBatchStream;
use datafusion::execution::memory_pool::FairSpillPool;
use datafusion::execution::object_store::ObjectStoreUrl;
use datafusion::execution::runtime_env::RuntimeEnvBuilder;
use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use datafusion::prelude::{SessionConfig, SessionContext};
use futures::TryStreamExt;
use hyperd_core::auth::UserContext;
use hyperd_core::config::{SqlDialect, TablePolicy};
use hyperd_core::policy::{
    PolicyError, extract_referenced_objects, normalize_object_name, validate_read_only,
};
use object_store::ObjectStore;
use serde_json::Value;
use thiserror::Error;
use tracing::debug;

use crate::coercion::{coerce_batches, json_rows_to_batches, ndjson_bytes_to_batches};
use crate::config::EngineConfig;
use crate::provider::GovernedTableProvider;
use crate::serialize::{QueryResult, batches_to_json_result};

/// Errors returned by [`GovernedEngine`].
#[derive(Debug, Error)]
pub enum EngineError {
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("DataFusion execution error: {0}")]
    DataFusion(#[from] DataFusionError),
    #[error("Arrow error: {0}")]
    Arrow(#[from] datafusion::arrow::error::ArrowError),
    #[error("Parquet error: {0}")]
    Parquet(#[from] datafusion::parquet::errors::ParquetError),
    #[error("Query timed out after {0}s")]
    Timeout(f64),
    #[error("Access denied or unknown dataset: {0}")]
    UnknownDataset(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(String),
}

/// Hardened, per-request Apache DataFusion execution engine.
///
/// Each instance holds an isolated `SessionContext` with a bounded memory pool, zero default
/// filesystem/external table factories, and pre-registered [`GovernedTableProvider`] datasets.
pub struct GovernedEngine {
    user: UserContext,
    config: EngineConfig,
    ctx: SessionContext,
    registered_tables: HashSet<String>,
}

impl GovernedEngine {
    /// Create a fresh, isolated per-request engine for `user`.
    pub fn new(user: UserContext, config: EngineConfig) -> Result<Self, EngineError> {
        let runtime = RuntimeEnvBuilder::new()
            .with_memory_pool(Arc::new(FairSpillPool::new(config.memory_limit_bytes)))
            .build_arc()?;

        let session_cfg = SessionConfig::new().with_target_partitions(config.target_partitions);
        let ctx = SessionContext::new_with_config_rt(session_cfg, runtime);

        Ok(Self {
            user,
            config,
            ctx,
            registered_tables: HashSet::new(),
        })
    }

    pub fn user(&self) -> &UserContext {
        &self.user
    }

    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Register a confined [`ObjectStore`] for a trusted [`ObjectStoreUrl`] so lazy DataFusion
    /// `ListingTable` providers can read Parquet/files without exposing external scan functions.
    pub fn register_object_store(&self, url: &ObjectStoreUrl, store: Arc<dyn ObjectStore>) {
        self.ctx
            .runtime_env()
            .register_object_store(url.as_ref(), store);
    }

    /// Register any DataFusion [`TableProvider`] wrapped in [`GovernedTableProvider`].
    pub fn register_provider(
        &mut self,
        logical_name: &str,
        provider: Arc<dyn TableProvider>,
        policy: Option<&TablePolicy>,
        allowed_columns: Option<&BTreeSet<String>>,
    ) -> Result<(), EngineError> {
        let governed = Arc::new(GovernedTableProvider::new(
            provider,
            &self.user,
            policy,
            allowed_columns,
            self.config.redaction_value.clone(),
        ));
        self.ctx.register_table(logical_name, governed)?;
        self.registered_tables
            .insert(normalize_object_name(logical_name));
        Ok(())
    }

    /// Register Arrow [`RecordBatch`]es under `logical_name` with numeric-string coercion and
    /// governance policies.
    pub fn register_batches(
        &mut self,
        logical_name: &str,
        batches: Vec<RecordBatch>,
        policy: Option<&TablePolicy>,
        allowed_columns: Option<&BTreeSet<String>>,
    ) -> Result<(), EngineError> {
        let coerced = coerce_batches(batches)?;
        let schema = match coerced.first() {
            Some(batch) => batch.schema(),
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
        let mem = Arc::new(MemTable::try_new(schema, partitions)?);
        self.register_provider(logical_name, mem, policy, allowed_columns)
    }

    /// Register JSON object rows under `logical_name`.
    pub fn register_json_rows(
        &mut self,
        logical_name: &str,
        rows: &[Value],
        policy: Option<&TablePolicy>,
        allowed_columns: Option<&BTreeSet<String>>,
    ) -> Result<(), EngineError> {
        let batches = json_rows_to_batches(rows)?;
        self.register_batches(logical_name, batches, policy, allowed_columns)
    }

    /// Register NDJSON bytes under `logical_name`.
    pub fn register_ndjson_bytes(
        &mut self,
        logical_name: &str,
        bytes: &[u8],
        policy: Option<&TablePolicy>,
        allowed_columns: Option<&BTreeSet<String>>,
    ) -> Result<(), EngineError> {
        let batches = ndjson_bytes_to_batches(bytes)?;
        self.register_batches(logical_name, batches, policy, allowed_columns)
    }

    /// Read a local Parquet file in trusted engine code and register it under `logical_name`.
    /// User-submitted SQL calling `read_parquet(...)` remains strictly forbidden.
    pub fn register_parquet_file(
        &mut self,
        logical_name: &str,
        path: impl AsRef<Path>,
        policy: Option<&TablePolicy>,
        allowed_columns: Option<&BTreeSet<String>>,
    ) -> Result<(), EngineError> {
        let file = File::open(path.as_ref())?;
        let reader = ParquetRecordBatchReaderBuilder::try_new(file)?.build()?;
        let mut batches = Vec::new();
        for batch in reader {
            batches.push(batch?);
        }
        self.register_batches(logical_name, batches, policy, allowed_columns)
    }

    /// Validate SQL is read-only and references only registered datasets.
    pub fn validate_sql(&self, sql: &str) -> Result<(), EngineError> {
        validate_read_only(sql, Some(SqlDialect::Postgres)).or_else(|err| match err {
            PolicyError::Parse(_) => validate_read_only(sql, None),
            other => Err(other),
        })?;

        let referenced = extract_referenced_objects(sql, None)?;
        for obj in referenced {
            if !self.registered_tables.contains(&obj) {
                return Err(EngineError::UnknownDataset(obj));
            }
        }
        Ok(())
    }

    /// Execute validated SQL and return a zero-copy Arrow [`SendableRecordBatchStream`].
    ///
    /// This is the streaming execution boundary for high-throughput transports (such as an
    /// optional Apache Arrow Flight gRPC endpoint) without JSON serialization overhead.
    pub async fn execute_stream(
        &self,
        sql: &str,
    ) -> Result<SendableRecordBatchStream, EngineError> {
        self.validate_sql(sql)?;
        debug!(user = %self.user.user_id(), sql = %sql, "streaming governed DataFusion query");

        let timeout = Duration::from_secs_f64(self.config.query_timeout_sec.max(0.001));
        let fut = async {
            let df = self.ctx.sql(sql).await?;
            let stream = df.execute_stream().await?;
            Ok::<_, EngineError>(stream)
        };

        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| EngineError::Timeout(self.config.query_timeout_sec))?
    }

    /// Execute validated SQL with a hard timeout and return Arrow [`RecordBatch`]es.
    pub async fn execute_arrow(&self, sql: &str) -> Result<Vec<RecordBatch>, EngineError> {
        self.validate_sql(sql)?;
        debug!(user = %self.user.user_id(), sql = %sql, "executing governed DataFusion query");

        let timeout = Duration::from_secs_f64(self.config.query_timeout_sec.max(0.001));
        let fut = async {
            let df = self.ctx.sql(sql).await?;
            let stream = df.execute_stream().await?;
            let batches: Vec<RecordBatch> = stream.try_collect().await?;
            Ok::<_, EngineError>(batches)
        };

        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| EngineError::Timeout(self.config.query_timeout_sec))?
    }

    /// Execute validated SQL and return a bounded JSON [`QueryResult`].
    pub async fn execute_json(&self, sql: &str) -> Result<QueryResult, EngineError> {
        let batches = self.execute_arrow(sql).await?;
        batches_to_json_result(
            &batches,
            self.config.max_result_rows,
            self.config.max_response_bytes,
        )
    }
}
