//! Authorization and SQL guardrail policies.

mod authorizer;
mod rbac;
mod row_policy;
mod sql;

pub use authorizer::{can_access_source, can_call_tool, is_tool_exposed};
pub use rbac::{
    SchemaColumn, SchemaObject, build_user_schema, can_access_column, can_access_object,
    configured_object_names, effective_column_roles, effective_db_roles, effective_object_roles,
    filter_schema_objects, has_object_restrictions, is_object_allowed, match_db_object,
    normalize_object_name, qualified_object_name, user_allowed_object_names,
};
pub use row_policy::{RowFilter, resolve_masked_columns, resolve_row_filter};
pub use sql::{
    PolicyError, disallowed_columns_for_query, extract_referenced_objects, parse,
    validate_read_only, validate_sql_allowed_objects, validate_sql_for_user,
};
