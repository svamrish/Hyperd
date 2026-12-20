//! Core governance primitives for `hyperd`: identity ([`auth`]), configuration ([`config`]),
//! and authorization/SQL guardrail policy ([`policy`]).

pub mod auth;
pub mod config;
pub mod policy;

/// Crate identifier for workspace diagnostics.
pub const CRATE_NAME: &str = "hyperd-core";

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_name_matches_package() {
        assert_eq!(CRATE_NAME, env!("CARGO_PKG_NAME"));
    }
}
