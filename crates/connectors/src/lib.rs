//! Source connectors for `hyperd`.
//!
//! Planned Phase 3–4 scope: feature-gated adapters for relational databases, REST/HTTP APIs,
//! upstream MCP servers, local filesystems & mounted file shares, Apache Parquet,
//! Apache Iceberg, and Delta Lake.

/// Crate identifier for workspace diagnostics.
pub const CRATE_NAME: &str = "hyperd-connectors";

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_name_matches_package() {
        assert_eq!(CRATE_NAME, env!("CARGO_PKG_NAME"));
        assert_eq!(hyperd_storage::CRATE_NAME, "hyperd-storage");
        assert_eq!(hyperd_engine::CRATE_NAME, "hyperd-engine");
    }
}
