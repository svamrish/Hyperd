//! Confined storage abstraction over `object_store` for local filesystems, mounted
//! network shares (SMB/NFS), and cloud object storage (`s3://`, `gs://`, `az://`).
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

enum StoreBackend {
    Local {
        canonical_root: PathBuf,
        store: Arc<LocalFileSystem>,
    },
    #[cfg(any(feature = "cloud-s3", feature = "cloud-gcs", feature = "cloud-azure"))]
    Cloud {
        root_prefix: String,
        store: Arc<dyn ObjectStore>,
    },
}

/// Storage wrapper enforcing root confinement, symlink safety, allowed prefixes, and scan limits.
pub struct ConfinedObjectStore {
    root_uri: String,
    allowed_prefixes: Vec<String>,
    scan_limits: ScanLimitsConfig,
    backend: StoreBackend,
}

impl ConfinedObjectStore {
    /// Construct a confined local, mounted-share, or cloud object store from [`StorageConfig`].
    pub fn from_config(
        config: &StorageConfig,
        scan_limits: Option<ScanLimitsConfig>,
    ) -> Result<Self, StorageError> {
        let trimmed = config.root_uri.trim();
        if trimmed.is_empty() {
            return Err(StorageError::InvalidRoot {
                uri: config.root_uri.clone(),
                reason: "root_uri must not be empty".to_owned(),
            });
        }

        let allowed_prefixes = config
            .allowed_prefixes
            .iter()
            .map(|p| normalize_prefix(p, &config.root_uri))
            .filter(|p| !p.is_empty())
            .collect();

        let backend = if let Some(rest) = trimmed.strip_prefix("s3://") {
            build_s3_backend(config, rest)?
        } else if let Some(rest) = trimmed.strip_prefix("gs://") {
            build_gcs_backend(config, rest)?
        } else if let Some(rest) = trimmed
            .strip_prefix("az://")
            .or_else(|| trimmed.strip_prefix("abfs://"))
        {
            build_azure_backend(config, rest)?
        } else {
            let raw_path = strip_file_scheme(trimmed)?;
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
            StoreBackend::Local {
                canonical_root,
                store,
            }
        };

        Ok(Self {
            root_uri: config.root_uri.clone(),
            allowed_prefixes,
            scan_limits: scan_limits.unwrap_or_default(),
            backend,
        })
    }

    pub fn root_uri(&self) -> &str {
        &self.root_uri
    }

    pub fn canonical_root(&self) -> Option<&Path> {
        match &self.backend {
            StoreBackend::Local { canonical_root, .. } => Some(canonical_root),
            #[cfg(any(feature = "cloud-s3", feature = "cloud-gcs", feature = "cloud-azure"))]
            StoreBackend::Cloud { .. } => None,
        }
    }

    pub fn inner_store(&self) -> Arc<dyn ObjectStore> {
        match &self.backend {
            StoreBackend::Local { store, .. } => Arc::clone(store) as Arc<dyn ObjectStore>,
            #[cfg(any(feature = "cloud-s3", feature = "cloud-gcs", feature = "cloud-azure"))]
            StoreBackend::Cloud { store, .. } => Arc::clone(store),
        }
    }

    /// Validate a relative path and return its canonical local [`PathBuf`] inside `canonical_root`.
    pub fn resolve_local_path(&self, rel_path: &str) -> Result<PathBuf, StorageError> {
        let clean = sanitize_relative_path(rel_path)?;
        self.check_allowed_prefix(&clean)?;

        match &self.backend {
            StoreBackend::Local { canonical_root, .. } => {
                let joined = canonical_root.join(&clean);
                let canonical = fs::canonicalize(&joined)?;
                if !canonical.starts_with(canonical_root) {
                    return Err(StorageError::SymlinkEscape(rel_path.to_owned()));
                }
                Ok(canonical)
            }
            #[cfg(any(feature = "cloud-s3", feature = "cloud-gcs", feature = "cloud-azure"))]
            StoreBackend::Cloud { .. } => Err(StorageError::InvalidRoot {
                uri: self.root_uri.clone(),
                reason: "resolve_local_path is only valid for local/mounted storage roots"
                    .to_owned(),
            }),
        }
    }

    /// List files under an optional relative prefix, enforcing symlink confinement,
    /// `allowed_prefixes`, and `max_files_per_scan`.
    pub async fn list_files(&self, prefix: Option<&str>) -> Result<Vec<FileEntry>, StorageError> {
        let rel_prefix = match prefix.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let clean = sanitize_relative_path(raw)?;
                self.check_allowed_prefix(&clean)?;
                Some(clean)
            }
            None => None,
        };

        let store = self.inner_store();
        let full_obj_prefix = match (&self.backend, &rel_prefix) {
            (StoreBackend::Local { .. }, Some(p)) => Some(ObjectPath::from(p.as_str())),
            (StoreBackend::Local { .. }, None) => None,
            #[cfg(any(feature = "cloud-s3", feature = "cloud-gcs", feature = "cloud-azure"))]
            (StoreBackend::Cloud { root_prefix, .. }, Some(p)) => {
                let joined = if root_prefix.is_empty() {
                    p.clone()
                } else {
                    format!("{root_prefix}/{p}")
                };
                Some(ObjectPath::from(joined.as_str()))
            }
            #[cfg(any(feature = "cloud-s3", feature = "cloud-gcs", feature = "cloud-azure"))]
            (StoreBackend::Cloud { root_prefix, .. }, None) => {
                if root_prefix.is_empty() {
                    None
                } else {
                    Some(ObjectPath::from(root_prefix.as_str()))
                }
            }
        };

        let mut stream = store.list(full_obj_prefix.as_ref());
        let mut out = Vec::new();
        let max_files = self.scan_limits.max_files_per_scan;

        while let Some(meta) = stream.try_next().await? {
            let full_loc = meta.location.to_string();
            let rel = match &self.backend {
                StoreBackend::Local { .. } => full_loc,
                #[cfg(any(feature = "cloud-s3", feature = "cloud-gcs", feature = "cloud-azure"))]
                StoreBackend::Cloud { root_prefix, .. } => {
                    if root_prefix.is_empty() {
                        full_loc
                    } else if let Some(stripped) = full_loc.strip_prefix(&format!("{root_prefix}/"))
                    {
                        stripped.to_owned()
                    } else {
                        continue;
                    }
                }
            };

            if self.check_allowed_prefix(&rel).is_err() {
                continue;
            }

            if let Some(canonical_root) = self.canonical_root() {
                let joined = canonical_root.join(&rel);
                let Ok(canonical) = fs::canonicalize(&joined) else {
                    continue;
                };
                if !canonical.starts_with(canonical_root) {
                    continue;
                }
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

        let effective_limit = match (self.scan_limits.max_bytes_scanned, max_bytes) {
            (Some(a), Some(b)) => Some(a.min(b as u64)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b as u64),
            (None, None) => None,
        };

        let obj_path = match &self.backend {
            StoreBackend::Local { .. } => {
                let canonical = self.resolve_local_path(&clean)?;
                let size = fs::metadata(&canonical)?.len();
                if let Some(limit) = effective_limit
                    && size > limit
                {
                    return Err(StorageError::ScanLimitExceeded(format!(
                        "file '{clean}' is {size} bytes, exceeding limit of {limit} bytes"
                    )));
                }
                ObjectPath::from(clean.as_str())
            }
            #[cfg(any(feature = "cloud-s3", feature = "cloud-gcs", feature = "cloud-azure"))]
            StoreBackend::Cloud { root_prefix, .. } => {
                let full = if root_prefix.is_empty() {
                    clean.clone()
                } else {
                    format!("{root_prefix}/{clean}")
                };
                let p = ObjectPath::from(full.as_str());
                if let Some(limit) = effective_limit {
                    let head = self.inner_store().head(&p).await?;
                    if head.size > limit {
                        return Err(StorageError::ScanLimitExceeded(format!(
                            "file '{clean}' is {} bytes, exceeding limit of {limit} bytes",
                            head.size
                        )));
                    }
                }
                p
            }
        };

        let payload = self.inner_store().get(&obj_path).await?.bytes().await?;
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

#[cfg(feature = "cloud-s3")]
fn build_s3_backend(config: &StorageConfig, rest: &str) -> Result<StoreBackend, StorageError> {
    let (bucket, prefix) = split_bucket_and_prefix(rest, &config.root_uri)?;
    let mut builder = object_store::aws::AmazonS3Builder::from_env().with_bucket_name(bucket);
    if let Some(region) = &config.region {
        builder = builder.with_region(region);
    }
    if let Some(endpoint) = &config.endpoint {
        builder = builder.with_endpoint(endpoint).with_allow_http(true);
    }
    if let Some(key) = &config.access_key_id {
        builder = builder.with_access_key_id(key.expose());
    }
    if let Some(secret) = &config.secret_access_key {
        builder = builder.with_secret_access_key(secret.expose());
    }
    if config.allow_anonymous {
        builder = builder.with_skip_signature(true);
    }
    let store = Arc::new(builder.build()?);
    Ok(StoreBackend::Cloud {
        root_prefix: prefix,
        store,
    })
}

#[cfg(not(feature = "cloud-s3"))]
fn build_s3_backend(config: &StorageConfig, _rest: &str) -> Result<StoreBackend, StorageError> {
    Err(StorageError::InvalidRoot {
        uri: config.root_uri.clone(),
        reason: "S3 support requires compiling with the `cloud-s3` feature".to_owned(),
    })
}

#[cfg(feature = "cloud-gcs")]
fn build_gcs_backend(config: &StorageConfig, rest: &str) -> Result<StoreBackend, StorageError> {
    let (bucket, prefix) = split_bucket_and_prefix(rest, &config.root_uri)?;
    let mut builder =
        object_store::gcp::GoogleCloudStorageBuilder::from_env().with_bucket_name(bucket);
    if config.allow_anonymous {
        builder = builder.with_skip_signature(true);
    }
    let store = Arc::new(builder.build()?);
    Ok(StoreBackend::Cloud {
        root_prefix: prefix,
        store,
    })
}

#[cfg(not(feature = "cloud-gcs"))]
fn build_gcs_backend(config: &StorageConfig, _rest: &str) -> Result<StoreBackend, StorageError> {
    Err(StorageError::InvalidRoot {
        uri: config.root_uri.clone(),
        reason: "GCS support requires compiling with the `cloud-gcs` feature".to_owned(),
    })
}

#[cfg(feature = "cloud-azure")]
fn build_azure_backend(config: &StorageConfig, rest: &str) -> Result<StoreBackend, StorageError> {
    let (container, prefix) = split_bucket_and_prefix(rest, &config.root_uri)?;
    let mut builder =
        object_store::azure::MicrosoftAzureBuilder::from_env().with_container_name(container);
    if let Some(account) = &config.access_key_id {
        builder = builder.with_account(account.expose());
    }
    if let Some(key) = &config.secret_access_key {
        builder = builder.with_access_key(key.expose());
    }
    if config.allow_anonymous {
        builder = builder.with_skip_signature(true);
    }
    let store = Arc::new(builder.build()?);
    Ok(StoreBackend::Cloud {
        root_prefix: prefix,
        store,
    })
}

#[cfg(not(feature = "cloud-azure"))]
fn build_azure_backend(config: &StorageConfig, _rest: &str) -> Result<StoreBackend, StorageError> {
    Err(StorageError::InvalidRoot {
        uri: config.root_uri.clone(),
        reason: "Azure support requires compiling with the `cloud-azure` feature".to_owned(),
    })
}

#[cfg(any(feature = "cloud-s3", feature = "cloud-gcs", feature = "cloud-azure"))]
fn split_bucket_and_prefix(rest: &str, full_uri: &str) -> Result<(String, String), StorageError> {
    let trimmed = rest.trim_matches('/');
    if trimmed.is_empty() {
        return Err(StorageError::InvalidRoot {
            uri: full_uri.to_owned(),
            reason: "Missing bucket/container name in cloud URI".to_owned(),
        });
    }
    match trimmed.split_once('/') {
        Some((bucket, prefix)) => Ok((bucket.to_owned(), prefix.trim_matches('/').to_owned())),
        None => Ok((trimmed.to_owned(), String::new())),
    }
}

fn strip_file_scheme(uri: &str) -> Result<PathBuf, StorageError> {
    if let Some(rest) = uri.strip_prefix("file://") {
        #[cfg(windows)]
        let path_str = rest.strip_prefix('/').unwrap_or(rest);
        #[cfg(not(windows))]
        let path_str = rest;
        return Ok(PathBuf::from(path_str));
    }
    if uri.contains("://") {
        return Err(StorageError::InvalidRoot {
            uri: uri.to_owned(),
            reason: "Unsupported storage URI scheme".to_owned(),
        });
    }
    Ok(PathBuf::from(uri))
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
