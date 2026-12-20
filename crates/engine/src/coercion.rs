use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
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

/// Single-pass numeric coercion over an iterator of `Option<&str>`.
/// Parses each string at most once: starts in `Int64` mode and promotes once to `Float64`
/// if a strict floating-point literal is encountered; aborts immediately on non-numeric strings.
fn try_coerce_strings<'a>(
    len: usize,
    iter: impl Iterator<Item = Option<&'a str>>,
) -> Option<(DataType, ArrayRef)> {
    let mut non_null = 0usize;
    let mut ints: Option<Vec<Option<i64>>> = Some(Vec::with_capacity(len));
    let mut floats: Option<Vec<Option<f64>>> = None;

    for opt in iter {
        match opt {
            None => {
                if let Some(v) = ints.as_mut() {
                    v.push(None);
                } else if let Some(v) = floats.as_mut() {
                    v.push(None);
                }
            }
            Some(raw) => {
                non_null += 1;
                let trimmed = raw.trim();
                if let Some(int_vec) = ints.as_mut() {
                    if is_strict_int(trimmed)
                        && let Ok(n) = trimmed.parse::<i64>()
                    {
                        int_vec.push(Some(n));
                        continue;
                    }
                    // Promote buffered ints to floats once if this value is a strict float.
                    if is_strict_float(trimmed)
                        && let Ok(f) = trimmed.parse::<f64>()
                    {
                        let mut fvec: Vec<Option<f64>> = Vec::with_capacity(len);
                        for prev in int_vec.iter() {
                            fvec.push(prev.map(|i| i as f64));
                        }
                        fvec.push(Some(f));
                        ints = None;
                        floats = Some(fvec);
                        continue;
                    }
                    return None;
                } else if let Some(fvec) = floats.as_mut() {
                    if is_strict_float(trimmed)
                        && let Ok(f) = trimmed.parse::<f64>()
                    {
                        fvec.push(Some(f));
                    } else {
                        return None;
                    }
                }
            }
        }
    }

    if non_null == 0 {
        return None;
    }

    if let Some(int_vec) = ints {
        let mut builder = Int64Builder::with_capacity(len);
        for v in int_vec {
            match v {
                Some(n) => builder.append_value(n),
                None => builder.append_null(),
            }
        }
        return Some((DataType::Int64, Arc::new(builder.finish())));
    }

    if let Some(fvec) = floats {
        let mut builder = Float64Builder::with_capacity(len);
        for v in fvec {
            match v {
                Some(f) => builder.append_value(f),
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
                .and_then(|arr| try_coerce_strings(arr.len(), arr.iter())),
            DataType::LargeUtf8 => col
                .as_any()
                .downcast_ref::<LargeStringArray>()
                .and_then(|arr| try_coerce_strings(arr.len(), arr.iter())),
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
/// Returns `Cow::Borrowed(rows)` with zero cloning when no column has mixed types.
fn normalize_mixed_json_rows<'a>(rows: &'a [Value]) -> Cow<'a, [Value]> {
    // Single pass: track `(has_string, has_non_string)` per key.
    let mut key_flags: HashMap<&'a str, (bool, bool)> = HashMap::new();
    for row in rows {
        if let Value::Object(map) = row {
            for (k, val) in map {
                match val {
                    Value::Null => {}
                    Value::String(_) => {
                        key_flags.entry(k.as_str()).or_insert((false, false)).0 = true;
                    }
                    _ => {
                        key_flags.entry(k.as_str()).or_insert((false, false)).1 = true;
                    }
                }
            }
        }
    }

    let mixed_keys: HashSet<&'a str> = key_flags
        .into_iter()
        .filter_map(|(k, (has_s, has_other))| (has_s && has_other).then_some(k))
        .collect();

    if mixed_keys.is_empty() {
        return Cow::Borrowed(rows);
    }

    let owned = rows
        .iter()
        .map(|row| {
            let Value::Object(map) = row else {
                return row.clone();
            };
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if mixed_keys.contains(k.as_str()) {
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
        .collect();
    Cow::Owned(owned)
}

/// Convert JSON object rows into coerced Arrow [`RecordBatch`]es.
pub fn json_rows_to_batches(rows: &[Value]) -> Result<Vec<RecordBatch>, EngineError> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let normalized = normalize_mixed_json_rows(rows);
    let schema = Arc::new(infer_json_schema_from_iterator(normalized.iter().map(Ok))?);
    let mut decoder = ReaderBuilder::new(schema).build_decoder()?;
    decoder.serialize(normalized.as_ref())?;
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
    json_rows_to_batches(&rows)
}
