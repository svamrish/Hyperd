//! Unified source registry for `hyperd`.
//!
//! Planned Phase 2 scope: concurrent startup probing, source health tracking, per-user
//! catalog/schema projection, cross-source federated queries, and TTL + snapshot-aware caching.

/// Crate identifier for workspace diagnostics.
pub const CRATE_NAME: &str = "hyperd-registry";

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_name_matches_package() {
        assert_eq!(CRATE_NAME, env!("CARGO_PKG_NAME"));
        assert_eq!(hyperd_connectors::CRATE_NAME, "hyperd-connectors");
    }
}
