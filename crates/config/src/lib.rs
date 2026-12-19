//! Configuration models and loader for `hyperd`.
//!
//! Planned Phase 1 scope: YAML loading (`ConnectionsFile`, `SourceConfig`, `DbConfig`,
//! `TablePolicy`, storage/catalog/scan-limit configs), `${VAR}` expansion, and `db_config` merging.

/// Crate identifier for workspace diagnostics.
pub const CRATE_NAME: &str = "hyperd-config";

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_name_matches_package() {
        assert_eq!(CRATE_NAME, env!("CARGO_PKG_NAME"));
    }
}
