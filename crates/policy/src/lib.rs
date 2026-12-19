//! Authorization and SQL guardrail policies for `hyperd`.
//!
//! Planned Phase 1 scope: hierarchical RBAC (`source -> database -> object -> column`),
//! static schema projection, `sqlparser-rs` read-only SQL validation, and column filtering.

/// Crate identifier for workspace diagnostics.
pub const CRATE_NAME: &str = "hyperd-policy";

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_name_matches_package() {
        assert_eq!(CRATE_NAME, env!("CARGO_PKG_NAME"));
        assert_eq!(hyperd_auth::CRATE_NAME, "hyperd-auth");
        assert_eq!(hyperd_config::CRATE_NAME, "hyperd-config");
    }
}
