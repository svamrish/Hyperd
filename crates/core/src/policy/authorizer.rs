use crate::auth::UserContext;
use crate::config::SourceConfig;
use crate::policy::rbac::{can_access_object, effective_db_roles};

/// Source-level access: database roles grant access; otherwise any accessible object does.
/// Fails closed when neither roles nor objects are configured.
pub fn can_access_source(source: &SourceConfig, user: &UserContext) -> bool {
    let db_roles = effective_db_roles(source);
    if !db_roles.is_empty() && user.has_any_role(&db_roles) {
        return true;
    }
    if let Some(db) = &source.db_schema
        && !db.objects.is_empty()
    {
        return db
            .objects
            .iter()
            .any(|obj| can_access_object(source, obj, user));
    }
    false
}

/// Tool-level access: requires source access, then `tool_permissions` (empty list denies).
pub fn can_call_tool(source: &SourceConfig, raw_tool_name: &str, user: &UserContext) -> bool {
    if !can_access_source(source, user) {
        return false;
    }
    match source.tool_permissions.get(raw_tool_name) {
        Some(roles) => user.has_any_role(roles),
        None => true,
    }
}

/// Whether a discovered tool passes the source's `allow_tools` / `block_tools` filters.
pub fn is_tool_exposed(source: &SourceConfig, tool_name: &str) -> bool {
    if let Some(allow) = &source.allow_tools
        && !allow.iter().any(|t| t == tool_name)
    {
        return false;
    }
    !source.block_tools.iter().any(|t| t == tool_name)
}
