//! Structured audit logging for every governed MCP request.

use hyperd_core::auth::UserContext;
use hyperd_core::config::scrub_secrets;
use serde::Serialize;
use tracing::{info, warn};

/// Structured audit record emitted for every MCP tool execution.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent<'a> {
    pub user_id: &'a str,
    pub tenant_id: &'a str,
    pub roles: &'a [String],
    pub tool: &'a str,
    pub source_id: Option<&'a str>,
    pub rows_returned: Option<usize>,
    pub truncated: Option<bool>,
    pub duration_ms: u64,
    pub outcome: &'a str,
    pub error: Option<String>,
}

/// Emit a structured audit event via `tracing` under target `hyperd::audit`.
/// Any error string is scrubbed via [`scrub_secrets`] before logging.
#[allow(clippy::too_many_arguments)]
pub fn record_audit(
    user: &UserContext,
    tool: &str,
    source_id: Option<&str>,
    rows_returned: Option<usize>,
    truncated: Option<bool>,
    duration_ms: u64,
    outcome: &str,
    error: Option<&str>,
) {
    let scrubbed_err = error.map(scrub_secrets);
    let event = AuditEvent {
        user_id: user.user_id(),
        tenant_id: user.tenant_id(),
        roles: user.roles(),
        tool,
        source_id,
        rows_returned,
        truncated,
        duration_ms,
        outcome,
        error: scrubbed_err,
    };

    let roles_csv = event.roles.join(",");
    if let Some(ref err) = event.error {
        warn!(
            target: "hyperd::audit",
            user_id = %event.user_id,
            tenant_id = %event.tenant_id,
            roles = %roles_csv,
            tool = %event.tool,
            source_id = event.source_id.unwrap_or(""),
            duration_ms = event.duration_ms,
            outcome = %event.outcome,
            error = %err,
            "audit"
        );
    } else {
        info!(
            target: "hyperd::audit",
            user_id = %event.user_id,
            tenant_id = %event.tenant_id,
            roles = %roles_csv,
            tool = %event.tool,
            source_id = event.source_id.unwrap_or(""),
            rows_returned = event.rows_returned.unwrap_or(0),
            truncated = event.truncated.unwrap_or(false),
            duration_ms = event.duration_ms,
            outcome = %event.outcome,
            "audit"
        );
    }
}
