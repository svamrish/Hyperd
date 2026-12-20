//! Confined storage abstraction over `object_store` for local filesystems and mounted
//! network shares (SMB/NFS).
//!
//! Enforces canonical root-prefix confinement, `..` and symlink-escape rejection,
//! `allowed_prefixes`, and `ScanLimitsConfig` (`max_files_per_scan`, `max_bytes_scanned`).

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use futures::TryStreamExt;
use hyperd_core::config::{ScanLimitsConfig, StorageConfig};
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjectPath;
use object_store::{ObjectStore, ObjectStoreExt};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Metadata for a governed file inside a [`ConfinedObjectStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub size_bytes: u64,
    pub last_modified: String,
}

/// Errors returned by [`ConfinedObjectStore`].
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("Invalid storage root '{uri}': {reason}")]
    InvalidRoot { uri: String, reason: String },
    #[error("Path traversal or absolute path rejected: '{0}'")]
    PathTraversal(String),
    #[error("Path '{0}' is outside configured allowed_prefixes")]
    OutsideAllowedPrefix(String),
    #[error("Symlink escape rejected for path '{0}'")]
    SymlinkEscape(String),
    #[error("Scan limit exceeded: {0}")]
    ScanLimitExceeded(String),
    #[error("Object store error: {0}")]
    ObjectStore(#[from] object_store::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Storage wrapper enforcing root confinement, symlink safety, allowed prefixes, and scan limits.
pub struct ConfinedObjectStore {
    canonical_root: PathBuf,
    allowed_prefixes: Vec<String>,
    scan_limits: ScanLimitsConfig,
    store: Arc<LocalFileSystem>,
}

impl ConfinedObjectStore {
    /// Construct a confined local/mounted-share store from [`StorageConfig`].
    pub fn from_config(
        config: &StorageConfig,
        scan_limits: Option<ScanLimitsConfig>,
    ) -> Result<Self, StorageError> {
        let raw_path = strip_file_scheme(&config.root_uri)?;
        let canonical_root =
            fs::canonicalize(&raw_path).map_err(|err| StorageError::InvalidRoot {
                uri: config.root_uri.clone(),
                reason: err.to_string(),
            })?;
        if !canonical_root.is_dir() {
            return Err(StorageError::InvalidRoot {
                uri: config.root_uri.clone(),
                reason: "root_uri must point to an existing directory".to_owned(),
            });
        }

        let store = Arc::new(LocalFileSystem::new_with_prefix(&canonical_root)?);
        let allowed_prefixes = config
            .allowed_prefixes
            .iter()
            .map(|p| normalize_prefix(p, &config.root_uri))
            .filter(|p| !p.is_empty())
            .collect();

        Ok(Self {
            canonical_root,
            allowed_prefixes,
            scan_limits: scan_limits.unwrap_or_default(),
            store,
        })
    }

    pub fn canonical_root(&self) -> &Path {
        &self.canonical_root
    }

    pub fn inner_store(&self) -> Arc<dyn ObjectStore> {
        Arc::clone(&self.store) as Arc<dyn ObjectStore>
    }

    /// Validate a relative path and return its canonical local [`PathBuf`] inside `canonical_root`.
    pub fn resolve_local_path(&self, rel_path: &str) -> Result<PathBuf, StorageError> {
        let clean = sanitize_relative_path(rel_path)?;
        self.check_allowed_prefix(&clean)?;

        let joined = self.canonical_root.join(&clean);
        let canonical = fs::canonicalize(&joined)?;
        if !canonical.starts_with(&self.canonical_root) {
            return Err(StorageError::SymlinkEscape(rel_path.to_owned()));
        }
        Ok(canonical)
    }

    /// List files under an optional relative prefix, enforcing symlink confinement,
    /// `allowed_prefixes`, and `max_files_per_scan`.
    pub async fn list_files(&self, prefix: Option<&str>) -> Result<Vec<FileEntry>, StorageError> {
        let obj_prefix = match prefix.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let clean = sanitize_relative_path(raw)?;
                self.check_allowed_prefix(&clean)?;
                Some(ObjectPath::from(clean.as_str()))
            }
            None => None,
        };

        let mut stream = self.store.list(obj_prefix.as_ref());
        let mut out = Vec::new();
        let max_files = self.scan_limits.max_files_per_scan;

        while let Some(meta) = stream.try_next().await? {
            let rel = meta.location.to_string();
            if self.check_allowed_prefix(&rel).is_err() {
                continue;
            }
            // Verify symlink safety on every listed file.
            let joined = self.canonical_root.join(&rel);
            let Ok(canonical) = fs::canonicalize(&joined) else {
                continue;
            };
            if !canonical.starts_with(&self.canonical_root) {
                continue;
            }

            if let Some(limit) = max_files
                && (out.len() as u64) >= limit
            {
                return Err(StorageError::ScanLimitExceeded(format!(
                    "max_files_per_scan ({limit}) exceeded"
                )));
            }

            out.push(FileEntry {
                path: rel,
                size_bytes: meta.size,
                last_modified: meta.last_modified.to_rfc3339(),
            });
        }

        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    /// Read bytes of a confined file, enforcing `max_bytes_scanned` and optional caller cap.
    pub async fn read_bytes(
        &self,
        rel_path: &str,
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>, StorageError> {
        let clean = sanitize_relative_path(rel_path)?;
        self.check_allowed_prefix(&clean)?;

        let canonical = self.resolve_local_path(&clean)?;
        let meta = fs::metadata(&canonical)?;
        let size = meta.len();

        let effective_limit = match (self.scan_limits.max_bytes_scanned, max_bytes) {
            (Some(a), Some(b)) => Some(a.min(b as u64)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b as u64),
            (None, None) => None,
        };
        if let Some(limit) = effective_limit
            && size > limit
        {
            return Err(StorageError::ScanLimitExceeded(format!(
                "file '{clean}' is {size} bytes, exceeding limit of {limit} bytes"
            )));
        }

        let obj_path = ObjectPath::from(clean.as_str());
        let payload = self.store.get(&obj_path).await?.bytes().await?;
        Ok(payload.to_vec())
    }

    fn check_allowed_prefix(&self, clean_rel: &str) -> Result<(), StorageError> {
        if self.allowed_prefixes.is_empty() {
            return Ok(());
        }
        let norm = clean_rel.trim_start_matches('/');
        let allowed = self.allowed_prefixes.iter().any(|pref| {
            let p = pref.trim_end_matches('/');
            norm == p || norm.starts_with(&format!("{p}/"))
        });
        if allowed {
            Ok(())
        } else {
            Err(StorageError::OutsideAllowedPrefix(clean_rel.to_owned()))
        }
    }
}

fn strip_file_scheme(uri: &str) -> Result<PathBuf, StorageError> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err(StorageError::InvalidRoot {
            uri: uri.to_owned(),
            reason: "root_uri must not be empty".to_owned(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("file://") {
        // On Windows `file:///C:/...` -> `C:/...`; on Unix `file:///tmp/...` -> `/tmp/...`
        #[cfg(windows)]
        let path_str = rest.strip_prefix('/').unwrap_or(rest);
        #[cfg(not(windows))]
        let path_str = rest;
        return Ok(PathBuf::from(path_str));
    }
    if trimmed.contains("://") {
        return Err(StorageError::InvalidRoot {
            uri: uri.to_owned(),
            reason: "cloud URI schemes (s3://, gs://, az://) arrive in Phase 4".to_owned(),
        });
    }
    Ok(PathBuf::from(trimmed))
}

fn normalize_prefix(prefix: &str, root_uri: &str) -> String {
    let stripped = prefix
        .strip_prefix(root_uri)
        .unwrap_or(prefix)
        .replace('\\', "/");
    stripped.trim_matches('/').to_owned()
}

fn sanitize_relative_path(raw: &str) -> Result<String, StorageError> {
    if raw.contains('\0') {
        return Err(StorageError::PathTraversal(raw.to_owned()));
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(StorageError::PathTraversal(raw.to_owned()));
    }

    let mut parts = Vec::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| StorageError::PathTraversal(raw.to_owned()))?;
                if s.contains(':') {
                    return Err(StorageError::PathTraversal(raw.to_owned()));
                }
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(StorageError::PathTraversal(raw.to_owned()));
            }
        }
    }

    if parts.is_empty() {
        return Err(StorageError::PathTraversal(raw.to_owned()));
    }
    Ok(parts.join("/"))
}
