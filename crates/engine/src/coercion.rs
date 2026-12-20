use std::collections::BTreeSet;
use std::io::Cursor;
use std::sync::Arc;

use datafusion::arrow::array::{
    Array, ArrayRef, Float64Builder, Int64Builder, LargeStringArray, StringArray,
};
use datafusion::arrow::datatypes::{DataType, Field, Schema};
use datafusion::arrow::json::ReaderBuilder;
use datafusion::arrow::json::reader::infer_json_schema_from_iterator;
use datafusion::arrow::record_batch::RecordBatch;
use serde_json::{Map, Value};

use crate::EngineError;

/// Return `true` if `s` matches `^-?(?:0|[1-9]\d*)$` (preserving leading zeros like `"007"`).
fn is_strict_int(s: &str) -> bool {
    let body = s.strip_prefix('-').unwrap_or(s);
    if body.is_empty() {
        return false;
    }
    if body == "0" {
        return true;
    }
    let mut bytes = body.bytes();
    matches!(bytes.next(), Some(b'1'..=b'9')) && bytes.all(|b| b.is_ascii_digit())
}

/// Return `true` if `s` matches `^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$`.
fn is_strict_float(s: &str) -> bool {
    let body = s.strip_prefix('-').unwrap_or(s);
    if body.is_empty() {
        return false;
    }
    let (mantissa, exp) = match body.find(['e', 'E']) {
        Some(idx) => (&body[..idx], Some(&body[idx + 1..])),
        None => (body, None),
    };
    let (int_part, frac_part) = match mantissa.find('.') {
        Some(idx) => (&mantissa[..idx], Some(&mantissa[idx + 1..])),
        None => (mantissa, None),
    };
    if !is_strict_int(int_part) {
        return false;
    }
    if let Some(frac) = frac_part
        && (frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    if let Some(e) = exp {
        let e_digits = e.strip_prefix(['+', '-']).unwrap_or(e);
        if e_digits.is_empty() || !e_digits.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    true
}

fn try_coerce_str_iter<'a>(
    len: usize,
    iter_factory: impl Fn() -> Box<dyn Iterator<Item = Option<&'a str>> + 'a>,
) -> Option<(DataType, ArrayRef)> {
    let mut non_null = 0usize;
    let mut all_int = true;
    let mut all_float = true;

    for raw in iter_factory().flatten() {
        non_null += 1;
        let trimmed = raw.trim();
        if all_int && (!is_strict_int(trimmed) || trimmed.parse::<i64>().is_err()) {
            all_int = false;
        }
        if all_float && (!is_strict_float(trimmed) || trimmed.parse::<f64>().is_err()) {
            all_float = false;
        }
        if !all_int && !all_float {
            return None;
        }
    }

    if non_null == 0 {
        return None;
    }

    if all_int {
        let mut builder = Int64Builder::with_capacity(len);
        for opt in iter_factory() {
            match opt {
                Some(raw) => builder.append_value(raw.trim().parse::<i64>().ok()?),
                None => builder.append_null(),
            }
        }
        return Some((DataType::Int64, Arc::new(builder.finish())));
    }

    if all_float {
        let mut builder = Float64Builder::with_capacity(len);
        for opt in iter_factory() {
            match opt {
                Some(raw) => builder.append_value(raw.trim().parse::<f64>().ok()?),
                None => builder.append_null(),
            }
        }
        return Some((DataType::Float64, Arc::new(builder.finish())));
    }

    None
}

/// Coerce string-encoded numeric columns in `batch` to `Int64` or `Float64` while preserving
/// identifiers with leading zeros (e.g. `"007"`) and mixed/non-numeric strings.
pub fn coerce_numeric_string_columns(batch: RecordBatch) -> Result<RecordBatch, EngineError> {
    if batch.num_rows() == 0 || batch.num_columns() == 0 {
        return Ok(batch);
    }

    let schema = batch.schema();
    let mut new_fields = Vec::with_capacity(schema.fields().len());
    let mut new_cols = Vec::with_capacity(batch.num_columns());
    let mut changed = false;

    for (idx, field) in schema.fields().iter().enumerate() {
        let col = batch.column(idx);
        let coerced = match field.data_type() {
            DataType::Utf8 => col
                .as_any()
                .downcast_ref::<StringArray>()
                .and_then(|arr| try_coerce_str_iter(arr.len(), || Box::new(arr.iter()))),
            DataType::LargeUtf8 => col
                .as_any()
                .downcast_ref::<LargeStringArray>()
                .and_then(|arr| try_coerce_str_iter(arr.len(), || Box::new(arr.iter()))),
            _ => None,
        };

        if let Some((new_dt, new_arr)) = coerced {
            new_fields.push(Arc::new(Field::new(
                field.name(),
                new_dt,
                field.is_nullable(),
            )));
            new_cols.push(new_arr);
            changed = true;
        } else {
            new_fields.push(Arc::clone(field));
            new_cols.push(Arc::clone(col));
        }
    }

    if !changed {
        return Ok(batch);
    }
    let new_schema = Arc::new(Schema::new(new_fields));
    Ok(RecordBatch::try_new(new_schema, new_cols)?)
}

/// Coerce all batches in a slice.
pub fn coerce_batches(batches: Vec<RecordBatch>) -> Result<Vec<RecordBatch>, EngineError> {
    batches
        .into_iter()
        .map(coerce_numeric_string_columns)
        .collect()
}

/// Normalize mixed-type JSON columns (e.g. `"10"` and `10` in the same key) to strings so
/// Arrow JSON inference succeeds, then let [`coerce_numeric_string_columns`] promote pure numerics.
fn normalize_mixed_json_rows(rows: &[Value]) -> Vec<Value> {
    let mut key_order = Vec::new();
    let mut seen_keys = BTreeSet::new();
    for row in rows {
        if let Value::Object(map) = row {
            for k in map.keys() {
                if seen_keys.insert(k.clone()) {
                    key_order.push(k.clone());
                }
            }
        }
    }

    let mut string_coerce_keys = BTreeSet::new();
    for key in &key_order {
        let mut has_string = false;
        let mut has_non_string = false;
        for row in rows {
            if let Value::Object(map) = row
                && let Some(val) = map.get(key)
            {
                match val {
                    Value::Null => {}
                    Value::String(_) => has_string = true,
                    _ => has_non_string = true,
                }
            }
        }
        if has_string && has_non_string {
            string_coerce_keys.insert(key.clone());
        }
    }

    if string_coerce_keys.is_empty() {
        return rows.to_vec();
    }

    rows.iter()
        .map(|row| {
            let Value::Object(map) = row else {
                return row.clone();
            };
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if string_coerce_keys.contains(k) {
                    let coerced = match v {
                        Value::Null => Value::Null,
                        Value::String(s) => Value::String(s.clone()),
                        other => Value::String(other.to_string()),
                    };
                    out.insert(k.clone(), coerced);
                } else {
                    out.insert(k.clone(), v.clone());
                }
            }
            Value::Object(out)
        })
        .collect()
}

/// Convert JSON object rows into coerced Arrow [`RecordBatch`]es.
pub fn json_rows_to_batches(rows: &[Value]) -> Result<Vec<RecordBatch>, EngineError> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let normalized = normalize_mixed_json_rows(rows);
    let schema = Arc::new(infer_json_schema_from_iterator(normalized.iter().map(Ok))?);
    let mut decoder = ReaderBuilder::new(schema).build_decoder()?;
    decoder.serialize(&normalized)?;
    let Some(batch) = decoder.flush()? else {
        return Ok(Vec::new());
    };
    Ok(vec![coerce_numeric_string_columns(batch)?])
}

/// Parse newline-delimited JSON bytes into coerced Arrow [`RecordBatch`]es.
pub fn ndjson_bytes_to_batches(bytes: &[u8]) -> Result<Vec<RecordBatch>, EngineError> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(Vec::new());
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|err| EngineError::Serialization(format!("Invalid UTF-8 in NDJSON: {err}")))?;
    let mut rows = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|err| EngineError::Serialization(format!("Invalid NDJSON line: {err}")))?;
        rows.push(val);
    }
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let _ = Cursor::new(bytes);
    json_rows_to_batches(&rows)
}
