//! Identity and authentication primitives for `hyperd`.
//!
//! Planned Phase 1 scope: immutable `UserContext`, fail-closed role/claim helpers,
//! and JWT verification (`HS256`, `RS256`, `ES256`, optional JWKS).

/// Crate identifier for workspace diagnostics.
pub const CRATE_NAME: &str = "hyperd-auth";

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_name_matches_package() {
        assert_eq!(CRATE_NAME, env!("CARGO_PKG_NAME"));
    }
}
