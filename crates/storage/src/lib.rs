//! Confined storage abstraction for `hyperd`.
//!
//! Planned Phase 3 scope: `ConfinedObjectStore` over `object_store` (local FS, mounted SMB/NFS
//! shares, S3, GCS, Azure) with canonical root-prefix confinement, symlink-escape rejection,
//! and scan-limit enforcement.

/// Crate identifier for workspace diagnostics.
pub const CRATE_NAME: &str = "hyperd-storage";

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_name_matches_package() {
        assert_eq!(CRATE_NAME, env!("CARGO_PKG_NAME"));
        assert_eq!(hyperd_config::CRATE_NAME, "hyperd-config");
    }
}
