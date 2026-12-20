use serde_yaml_ng::Value;

use crate::config::ConfigError;

/// Recursively expand `${VAR_NAME}` placeholders in YAML string values.
///
/// Variable names must match `[A-Za-z_][A-Za-z0-9_]*`. Map keys are never expanded.
/// Returns [`ConfigError::MissingEnvVar`] if a referenced variable is absent.
pub fn expand_env_vars(
    value: Value,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Value, ConfigError> {
    match value {
        Value::String(s) => expand_string(&s, lookup).map(Value::String),
        Value::Sequence(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(expand_env_vars(item, lookup)?);
            }
            Ok(Value::Sequence(out))
        }
        Value::Mapping(map) => {
            let mut out = serde_yaml_ng::Mapping::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k, expand_env_vars(v, lookup)?);
            }
            Ok(Value::Mapping(out))
        }
        other => Ok(other),
    }
}

fn expand_string(
    input: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<String, ConfigError> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find('}') {
            let candidate = &after_open[..end];
            if is_valid_var_name(candidate) {
                let val = lookup(candidate)
                    .ok_or_else(|| ConfigError::MissingEnvVar(candidate.to_owned()))?;
                out.push_str(&val);
                rest = &after_open[end + 1..];
                continue;
            }
        }
        // Not a valid `${VAR}` placeholder — emit literally and keep scanning.
        out.push_str("${");
        rest = after_open;
    }

    out.push_str(rest);
    Ok(out)
}

fn is_valid_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}
