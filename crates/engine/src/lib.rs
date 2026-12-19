//! Hardened Apache DataFusion execution engine and confined storage for `hyperd`.
//!
//! Planned Phase 2 scope: per-request ephemeral `SessionContext` with isolated memory pool,
//! timeout cancellation, `GovernedTableProvider` (projection, fail-closed RLS `1=0` + fallback
//! `FilterExec`, most-permissive-role column masking), and bounded Arrow-to-JSON serialization.
//!
//! Planned Phase 3 scope: [`storage`] (`ConfinedObjectStore` over `object_store`).

pub mod storage;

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
