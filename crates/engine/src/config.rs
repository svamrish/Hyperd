/// Resource and security settings for a per-request [`crate::GovernedEngine`].
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Maximum query execution time in seconds before stream cancellation.
    pub query_timeout_sec: f64,
    /// Per-request memory cap in bytes enforced by DataFusion's `FairSpillPool`.
    pub memory_limit_bytes: usize,
    /// Target partitions / parallelism per request.
    pub target_partitions: usize,
    /// Replacement literal for redacted/masked columns.
    pub redaction_value: String,
    /// Maximum number of rows serialized into a JSON [`crate::QueryResult`].
    pub max_result_rows: usize,
    /// Maximum serialized JSON payload bytes before truncating results.
    pub max_response_bytes: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            query_timeout_sec: 5.0,
            memory_limit_bytes: 512 * 1024 * 1024,
            target_partitions: 2,
            redaction_value: "***REDACTED***".to_owned(),
            max_result_rows: 10_000,
            max_response_bytes: 4 * 1024 * 1024,
        }
    }
}
