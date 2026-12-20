use datafusion::arrow::json::ArrayWriter;
use datafusion::arrow::record_batch::RecordBatch;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::EngineError;

/// Bounded JSON result of a governed query execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryResult {
    pub rows: Vec<Value>,
    pub total_rows: usize,
    pub truncated: bool,
}

/// Convert Arrow [`RecordBatch`]es into a bounded [`QueryResult`], enforcing both row count
/// and serialized byte limits.
pub fn batches_to_json_result(
    batches: &[RecordBatch],
    max_rows: usize,
    max_bytes: usize,
) -> Result<QueryResult, EngineError> {
    let total_rows: usize = batches.iter().map(RecordBatch::num_rows).sum();
    if total_rows == 0 {
        return Ok(QueryResult {
            rows: Vec::new(),
            total_rows: 0,
            truncated: false,
        });
    }

    let refs: Vec<&RecordBatch> = batches.iter().collect();
    let mut writer = ArrayWriter::new(Vec::new());
    writer.write_batches(&refs)?;
    writer.finish()?;
    let all_rows: Vec<Value> = serde_json::from_slice(&writer.into_inner())
        .map_err(|err| EngineError::Serialization(err.to_string()))?;

    let mut rows = Vec::with_capacity(all_rows.len().min(max_rows));
    let mut byte_count = 2usize; // `[]`
    let mut truncated = false;

    for val in all_rows {
        if rows.len() >= max_rows {
            truncated = true;
            break;
        }
        let approx_bytes = serde_json::to_string(&val)
            .map_err(|err| EngineError::Serialization(err.to_string()))?
            .len()
            + 1;
        if byte_count + approx_bytes > max_bytes && !rows.is_empty() {
            truncated = true;
            break;
        }
        byte_count += approx_bytes;
        rows.push(val);
    }

    Ok(QueryResult {
        rows,
        total_rows,
        truncated,
    })
}
