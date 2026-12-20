use datafusion::arrow::json::LineDelimitedWriter;
use datafusion::arrow::record_batch::RecordBatch;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::EngineError;

/// Bounded JSON result of a governed query execution (row-oriented).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryResult {
    pub rows: Vec<Value>,
    pub total_rows: usize,
    pub truncated: bool,
}

/// Compact columnar JSON representation (`columns` + positional row arrays), reducing
/// repeated key overhead and LLM token usage by 50–70% on wide result sets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColumnarQueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub total_rows: usize,
    pub truncated: bool,
}

impl QueryResult {
    /// Convert this row-oriented [`QueryResult`] into a compact [`ColumnarQueryResult`].
    pub fn to_columnar(&self) -> ColumnarQueryResult {
        let mut columns: Vec<String> = Vec::new();
        for row in &self.rows {
            if let Value::Object(map) = row {
                for key in map.keys() {
                    if !columns.iter().any(|c| c == key) {
                        columns.push(key.clone());
                    }
                }
            }
        }

        let mut compact_rows = Vec::with_capacity(self.rows.len());
        for row in &self.rows {
            match row {
                Value::Object(map) => {
                    let vals = columns
                        .iter()
                        .map(|c| map.get(c).cloned().unwrap_or(Value::Null))
                        .collect();
                    compact_rows.push(vals);
                }
                other => compact_rows.push(vec![other.clone()]),
            }
        }

        ColumnarQueryResult {
            columns,
            rows: compact_rows,
            total_rows: self.total_rows,
            truncated: self.truncated,
        }
    }
}

/// Convert Arrow [`RecordBatch`]es into a bounded [`QueryResult`] in a single pass,
/// slicing batches to `max_rows` *before* JSON encoding and measuring serialized byte
/// lengths directly from the NDJSON byte stream without re-serializing rows.
pub fn batches_to_json_result(
    batches: &[RecordBatch],
    max_rows: usize,
    max_bytes: usize,
) -> Result<QueryResult, EngineError> {
    let total_rows: usize = batches.iter().map(RecordBatch::num_rows).sum();
    if total_rows == 0 || max_rows == 0 {
        return Ok(QueryResult {
            rows: Vec::new(),
            total_rows,
            truncated: total_rows > 0,
        });
    }

    let mut writer = LineDelimitedWriter::new(Vec::new());
    let mut remaining = max_rows;
    for batch in batches {
        if remaining == 0 {
            break;
        }
        let n = batch.num_rows();
        if n == 0 {
            continue;
        }
        let take = n.min(remaining);
        if take == n {
            writer.write(batch)?;
        } else {
            let sliced = batch.slice(0, take);
            writer.write(&sliced)?;
        }
        remaining -= take;
    }
    writer.finish()?;

    let ndjson_buf = writer.into_inner();
    let mut rows = Vec::with_capacity(total_rows.min(max_rows));
    let mut byte_count = 2usize; // `[]`
    let mut truncated = total_rows > max_rows;

    for line in ndjson_buf.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let approx_bytes = line.len() + 1;
        if byte_count + approx_bytes > max_bytes && !rows.is_empty() {
            truncated = true;
            break;
        }
        let val: Value = serde_json::from_slice(line)
            .map_err(|err| EngineError::Serialization(err.to_string()))?;
        byte_count += approx_bytes;
        rows.push(val);
    }

    Ok(QueryResult {
        rows,
        total_rows,
        truncated,
    })
}
