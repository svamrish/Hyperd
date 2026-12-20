//! In-memory configuration store backed by immutable, versioned [`ConfigSnapshot`]s.
//!
//! YAML files (or JSON payloads) act purely as bootstrap/reload inputs; all runtime reads
//! acquire an `Arc<ConfigSnapshot>` with zero deep cloning of [`SourceConfig`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use crate::config::{ConfigError, ConnectionsFile, SourceConfig};

/// Immutable point-in-time snapshot of all in-memory source configurations and active extensions.
#[derive(Debug, Clone)]
pub struct ConfigSnapshot {
    pub version: u64,
    pub extensions: BTreeSet<String>,
    pub sources: BTreeMap<String, Arc<SourceConfig>>,
}

impl ConfigSnapshot {
    fn from_connections(version: u64, file: ConnectionsFile) -> Self {
        let extensions = file
            .extensions
            .into_iter()
            .map(|e| e.trim().to_lowercase())
            .filter(|e| !e.is_empty())
            .collect();
        let sources = file
            .sources
            .into_iter()
            .map(|s| (s.id.clone(), Arc::new(s)))
            .collect();
        Self {
            version,
            extensions,
            sources,
        }
    }
}

/// Thread-safe, in-memory runtime configuration store supporting atomic snapshots and live
/// `upsert`, `remove`, and `replace_all` mutations.
#[derive(Debug)]
pub struct ConfigStore {
    inner: RwLock<Arc<ConfigSnapshot>>,
}

impl ConfigStore {
    /// Construct an empty in-memory store (version `0`).
    pub fn empty() -> Self {
        Self {
            inner: RwLock::new(Arc::new(ConfigSnapshot {
                version: 0,
                extensions: BTreeSet::new(),
                sources: BTreeMap::new(),
            })),
        }
    }

    /// Construct an in-memory store seeded from a [`ConnectionsFile`] (version `1`).
    pub fn new(file: ConnectionsFile) -> Self {
        Self {
            inner: RwLock::new(Arc::new(ConfigSnapshot::from_connections(1, file))),
        }
    }

    /// Return the current immutable [`ConfigSnapshot`] (O(1) `Arc::clone`).
    pub fn snapshot(&self) -> Arc<ConfigSnapshot> {
        match self.inner.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Return the current snapshot version counter.
    pub fn version(&self) -> u64 {
        self.snapshot().version
    }

    /// Look up a single source by ID without cloning its contents.
    pub fn get(&self, id: &str) -> Option<Arc<SourceConfig>> {
        self.snapshot().sources.get(id).cloned()
    }

    /// Insert or replace a single [`SourceConfig`] in memory after validation.
    /// Returns the new snapshot version.
    pub fn upsert(&self, source: SourceConfig) -> Result<u64, ConfigError> {
        source.validate()?;
        let mut guard = match self.inner.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut sources = guard.sources.clone();
        sources.insert(source.id.clone(), Arc::new(source));
        let next_version = guard.version + 1;
        *guard = Arc::new(ConfigSnapshot {
            version: next_version,
            extensions: guard.extensions.clone(),
            sources,
        });
        Ok(next_version)
    }

    /// Remove a source by ID. Returns `(removed_source, new_version)` if it existed.
    pub fn remove(&self, id: &str) -> Option<(Arc<SourceConfig>, u64)> {
        let mut guard = match self.inner.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !guard.sources.contains_key(id) {
            return None;
        }
        let mut sources = guard.sources.clone();
        let removed = sources.remove(id)?;
        let next_version = guard.version + 1;
        *guard = Arc::new(ConfigSnapshot {
            version: next_version,
            extensions: guard.extensions.clone(),
            sources,
        });
        Some((removed, next_version))
    }

    /// Atomically replace all in-memory sources (and extension list) from a validated
    /// [`ConnectionsFile`]. Returns the new snapshot version.
    pub fn replace_all(&self, file: ConnectionsFile) -> Result<u64, ConfigError> {
        file.validate()?;
        let mut guard = match self.inner.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let next_version = guard.version + 1;
        *guard = Arc::new(ConfigSnapshot::from_connections(next_version, file));
        Ok(next_version)
    }
}
