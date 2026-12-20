//! Hardened Apache DataFusion execution engine and confined storage for `hyperd`.
//!
//! Provides per-request isolated [`GovernedEngine`] sessions, pushdown-first
//! [`GovernedTableProvider`] (column projection, fail-closed RLS, role-based column masking),
//! vectorized Arrow numeric-string coercion, and bounded Arrow-to-JSON serialization.

pub mod coercion;
pub mod config;
pub mod provider;
pub mod sandbox;
pub mod serialize;
pub mod storage;

pub use config::EngineConfig;
pub use provider::GovernedTableProvider;
pub use sandbox::{EngineError, GovernedEngine};
pub use serialize::{ColumnarQueryResult, QueryResult, batches_to_json_result};

/// Crate identifier for workspace diagnostics.
pub const CRATE_NAME: &str = "hyperd-engine";

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_name_matches_package() {
        assert_eq!(CRATE_NAME, env!("CARGO_PKG_NAME"));
        assert_eq!(hyperd_core::CRATE_NAME, "hyperd-core");
    }
}
