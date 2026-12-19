//! Confined storage abstraction for `hyperd`.
//!
//! Planned Phase 3 scope: `ConfinedObjectStore` over `object_store` (local FS, mounted SMB/NFS
//! shares, S3, GCS, Azure) with canonical root-prefix confinement, symlink-escape rejection,
//! and scan-limit enforcement.
