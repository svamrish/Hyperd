use serde::Serialize;
use serde_json::Value;

use crate::auth::UserContext;
use crate::config::{ColumnConfig, DbObjectConfig, SourceConfig};

/// Column entry in a per-user projected schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SchemaColumn {
    pub name: String,
    #[serde(rename = "type")]
    pub r#type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Object entry in a per-user projected schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SchemaObject {
    pub name: String,
    #[serde(rename = "type")]
    pub r#type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub columns: Vec<SchemaColumn>,
}

/// Normalize a SQL object identifier: strip quotes/brackets/whitespace per part and lowercase.
pub fn normalize_object_name(name: &str) -> String {
    name.split('.')
        .map(|part| {
            part.trim()
                .trim_matches(|c| matches!(c, '"' | '`' | '[' | ']'))
                .to_lowercase()
        })
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(".")
}

/// Fully qualified `schema.name` for a configured object (falls back to `default_schema`).
pub fn qualified_object_name(source: &SourceConfig, obj: &DbObjectConfig) -> String {
    let schema = obj.schema.clone().or_else(|| {
        source
            .db_schema
            .as_ref()
            .and_then(|db| db.default_schema.clone())
    });
    match schema {
        Some(s) if !obj.name.contains('.') => format!("{s}.{}", obj.name),
        _ => obj.name.clone(),
    }
}

pub fn effective_db_roles(source: &SourceConfig) -> Vec<String> {
    if let Some(db) = &source.db_schema
        && !db.allowed_roles.is_empty()
    {
        return db.allowed_roles.clone();
    }
    source.allowed_roles.clone()
}

pub fn effective_object_roles(source: &SourceConfig, obj: &DbObjectConfig) -> Vec<String> {
    match &obj.allowed_roles {
        Some(roles) if !roles.is_empty() => roles.clone(),
        _ => effective_db_roles(source),
    }
}

pub fn effective_column_roles(
    source: &SourceConfig,
    obj: &DbObjectConfig,
    col: &ColumnConfig,
) -> Vec<String> {
    match &col.allowed_roles {
        Some(roles) if !roles.is_empty() => roles.clone(),
        _ => effective_object_roles(source, obj),
    }
}

pub fn can_access_object(source: &SourceConfig, obj: &DbObjectConfig, user: &UserContext) -> bool {
    let roles = effective_object_roles(source, obj);
    if !roles.is_empty() && !user.has_any_role(&roles) {
        return false;
    }
    if !obj.columns.is_empty() {
        return obj
            .columns
            .iter()
            .any(|col| can_access_column(source, obj, col, user));
    }
    true
}

pub fn can_access_column(
    source: &SourceConfig,
    obj: &DbObjectConfig,
    col: &ColumnConfig,
    user: &UserContext,
) -> bool {
    let roles = effective_column_roles(source, obj, col);
    if roles.is_empty() {
        return true;
    }
    user.has_any_role(&roles)
}

/// All configured object names (from `db_schema.objects` or `allowed_objects`).
pub fn configured_object_names(source: &SourceConfig) -> Vec<String> {
    if let Some(db) = &source.db_schema
        && !db.objects.is_empty()
    {
        return db
            .objects
            .iter()
            .map(|obj| qualified_object_name(source, obj))
            .collect();
    }
    source.allowed_objects.clone()
}

/// Object names permitted for `user`. Empty means unrestricted when no restrictions exist.
pub fn user_allowed_object_names(source: &SourceConfig, user: &UserContext) -> Vec<String> {
    if let Some(db) = &source.db_schema
        && !db.objects.is_empty()
    {
        return db
            .objects
            .iter()
            .filter(|obj| can_access_object(source, obj, user))
            .map(|obj| qualified_object_name(source, obj))
            .collect();
    }
    source.allowed_objects.clone()
}

pub fn has_object_restrictions(source: &SourceConfig) -> bool {
    source
        .db_schema
        .as_ref()
        .is_some_and(|db| !db.objects.is_empty())
        || !source.allowed_objects.is_empty()
}

/// Per-user filtered schema built directly from `source.db_schema`.
pub fn build_user_schema(source: &SourceConfig, user: &UserContext) -> Vec<SchemaObject> {
    let Some(db) = &source.db_schema else {
        return Vec::new();
    };
    db.objects
        .iter()
        .filter(|obj| can_access_object(source, obj, user))
        .map(|obj| SchemaObject {
            name: obj.name.clone(),
            r#type: obj.r#type.clone(),
            schema: obj.schema.clone().or_else(|| db.default_schema.clone()),
            description: obj.description.clone(),
            columns: obj
                .columns
                .iter()
                .filter(|col| can_access_column(source, obj, col, user))
                .map(|col| SchemaColumn {
                    name: col.name.clone(),
                    r#type: col.r#type.clone(),
                    description: col.description.clone(),
                })
                .collect(),
        })
        .collect()
}

/// `true` if `name` (optionally qualified by `schema`) matches an entry in `allowed_objects`.
pub fn is_object_allowed<S: AsRef<str>>(
    name: &str,
    allowed_objects: &[S],
    schema: Option<&str>,
) -> bool {
    if allowed_objects.is_empty() {
        return true;
    }
    let norm_allowed: Vec<String> = allowed_objects
        .iter()
        .filter(|a| !a.as_ref().trim().is_empty())
        .map(|a| normalize_object_name(a.as_ref()))
        .filter(|a| !a.is_empty())
        .collect();
    if norm_allowed.is_empty() {
        return true;
    }

    let norm_name = normalize_object_name(name);
    if norm_name.is_empty() {
        return false;
    }

    let mut candidates = vec![norm_name.clone()];
    if let Some((_, short)) = norm_name.rsplit_once('.') {
        candidates.push(short.to_owned());
    } else if let Some(schema) = schema {
        let norm_schema = normalize_object_name(schema);
        if !norm_schema.is_empty() {
            candidates.push(format!("{norm_schema}.{norm_name}"));
        }
    }

    for entry in &norm_allowed {
        if candidates.contains(entry) {
            return true;
        }
        if !norm_name.contains('.')
            && schema.is_none()
            && let Some((_, short)) = entry.rsplit_once('.')
            && short == norm_name
        {
            return true;
        }
    }
    false
}

/// Find the configured object matching a (possibly qualified) reference name.
pub fn match_db_object<'a>(source: &'a SourceConfig, ref_name: &str) -> Option<&'a DbObjectConfig> {
    let db = source.db_schema.as_ref()?;
    let norm_ref = normalize_object_name(ref_name);
    db.objects.iter().find(|obj| {
        let qname = normalize_object_name(&qualified_object_name(source, obj));
        let short = normalize_object_name(&obj.name);
        if norm_ref == qname || norm_ref == short {
            return true;
        }
        obj.schema.is_none()
            && norm_ref
                .rsplit_once('.')
                .is_some_and(|(_, tail)| tail == short)
    })
}

fn row_string(row: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| match row.get(*k) {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        _ => None,
    })
}

/// Filter discovery rows to objects permitted by `allowed_objects`.
pub fn filter_schema_objects<S: AsRef<str>>(
    rows: Vec<Value>,
    allowed_objects: &[S],
    strict: bool,
) -> Vec<Value> {
    if allowed_objects.is_empty() {
        return if strict { Vec::new() } else { rows };
    }
    rows.into_iter()
        .filter(|row| {
            let Value::Object(map) = row else {
                return false;
            };
            let name = row_string(
                map,
                &["name", "table_name", "object_name", "table", "relation"],
            );
            let schema = row_string(map, &["schema", "table_schema", "schema_name"]);
            name.is_some_and(|n| is_object_allowed(&n, allowed_objects, schema.as_deref()))
        })
        .collect()
}
