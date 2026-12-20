//! Unified source registry coordinating in-memory [`ConfigStore`], runtime extensions,
//! concurrent probing, authorization, schema projection, cross-source federated queries,
//! live `upsert`/`remove`/`reload`, and `moka` TTL + snapshot-aware caching.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use futures::future::join_all;
use hyperd_connectors::{
    ConnectorError, ExtensionRegistry, SourceConnector, ToolDescriptor,
    build_connector_with_extensions,
};
use hyperd_core::auth::UserContext;
use hyperd_core::config::{
    ConfigError, ConfigLoader, ConfigStore, ConnectionsFile, SourceConfig, scrub_secrets,
};
use hyperd_core::policy::{
    PolicyError, build_user_schema, can_access_column, can_access_source, can_call_tool,
    disallowed_columns_for_query, extract_referenced_objects, filter_schema_objects,
    has_object_restrictions, is_tool_exposed, match_db_object, user_allowed_object_names,
    validate_sql_for_user,
};
use hyperd_engine::{EngineConfig, EngineError, GovernedEngine, QueryResult};
use moka::future::Cache;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;
use tracing::{info, warn};

/// Health state of a registered source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum SourceStatus {
    Probing,
    Ready {
        tools: usize,
        schema_cached: bool,
        persistent_session: bool,
    },
    Degraded {
        error: String,
    },
}

/// Summary returned by [`UnifiedRegistry::get_sources_for_user`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSummary {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub source_type: String,
    pub status: String,
}

/// Sanitized admin-facing summary of an in-memory source (never exposes raw secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSourceSummary {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub source_type: String,
    pub allowed_roles: Vec<String>,
    pub status: SourceStatus,
}

/// Errors produced by [`UnifiedRegistry`].
#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("Invalid qualified tool name: {0}")]
    InvalidToolName(String),
    #[error("Unknown source: {0}")]
    UnknownSource(String),
    #[error("Source '{0}' has no registered connector")]
    ConnectorNotRegistered(String),
    #[error("Access denied: {0}")]
    AccessDenied(String),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Connector(#[from] ConnectorError),
    #[error(transparent)]
    Engine(#[from] EngineError),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    tenant_id: String,
    sorted_roles: Vec<String>,
    qualified_name: String,
    snapshot_key: Option<String>,
    canonical_args: String,
}

struct RegistryState {
    discovered_tools: HashMap<String, Vec<ToolDescriptor>>,
    cached_schemas: HashMap<String, Vec<Value>>,
    degraded_sources: HashMap<String, String>,
}

/// Coordinates in-memory configuration, extensions, source lifecycle, RBAC authorization,
/// discovery, federation, and TTL caching.
pub struct UnifiedRegistry {
    config_store: ConfigStore,
    extensions: ExtensionRegistry,
    connectors: RwLock<HashMap<String, Arc<dyn SourceConnector>>>,
    state: RwLock<RegistryState>,
    cache: Option<Cache<CacheKey, QueryResult>>,
    snapshot_cache: Option<Cache<String, Option<String>>>,
    engine_config: EngineConfig,
}

impl UnifiedRegistry {
    /// Create a registry seeded from a validated [`ConnectionsFile`] (stored in memory).
    pub fn new(config: ConnectionsFile) -> Self {
        Self::with_options(
            config,
            Duration::from_secs(60),
            128,
            EngineConfig::default(),
        )
    }

    /// Create an empty registry with no initial sources (sources can be added live via
    /// [`UnifiedRegistry::upsert_source`] or [`UnifiedRegistry::reload_config`]).
    pub fn empty() -> Self {
        Self::new(ConnectionsFile::default())
    }

    /// Create a registry with explicit cache TTL, max entries, and engine config.
    pub fn with_options(
        config: ConnectionsFile,
        cache_ttl: Duration,
        cache_max_entries: u64,
        engine_config: EngineConfig,
    ) -> Self {
        let cache = if cache_ttl.is_zero() || cache_max_entries == 0 {
            None
        } else {
            Some(
                Cache::builder()
                    .max_capacity(cache_max_entries)
                    .time_to_live(cache_ttl)
                    .build(),
            )
        };
        Self {
            config_store: ConfigStore::new(config),
            extensions: ExtensionRegistry::new(),
            connectors: RwLock::new(HashMap::new()),
            state: RwLock::new(RegistryState {
                discovered_tools: HashMap::new(),
                cached_schemas: HashMap::new(),
                degraded_sources: HashMap::new(),
            }),
            cache,
            snapshot_cache: None,
            engine_config,
        }
    }

    /// Attach an [`ExtensionRegistry`] of activated opt-in extensions (e.g. `LakehouseExtension`).
    pub fn with_extensions(mut self, extensions: ExtensionRegistry) -> Self {
        self.extensions = extensions;
        self
    }

    /// Enable an optional short TTL cache for `Connector::snapshot_key()` lookups.
    /// Defaults to disabled (`Duration::ZERO`, strict freshness on every call).
    pub fn with_metadata_ttl(mut self, ttl: Duration) -> Self {
        if ttl.is_zero() {
            self.snapshot_cache = None;
        } else {
            self.snapshot_cache =
                Some(Cache::builder().max_capacity(256).time_to_live(ttl).build());
        }
        self
    }

    /// Access the activated [`ExtensionRegistry`].
    pub fn extensions(&self) -> &ExtensionRegistry {
        &self.extensions
    }

    /// Access the in-memory [`ConfigStore`].
    pub fn config_store(&self) -> &ConfigStore {
        &self.config_store
    }

    /// Current monotonically increasing version of the in-memory configuration snapshot.
    pub fn config_version(&self) -> u64 {
        self.config_store.version()
    }

    /// Register a concrete [`SourceConnector`] implementation for `source_id`.
    pub fn register_connector(
        &self,
        source_id: impl Into<String>,
        connector: Arc<dyn SourceConnector>,
    ) {
        if let Ok(mut guard) = self.connectors.write() {
            guard.insert(source_id.into(), connector);
        }
    }

    /// Concurrently probe all configured sources in the current in-memory snapshot.
    /// Failures mark a source as `Degraded` without aborting startup of healthy sources.
    pub async fn startup(&self) {
        let snap = self.config_store.snapshot();
        let futures: Vec<_> = snap
            .sources
            .values()
            .map(|src| self.probe_source(src))
            .collect();
        join_all(futures).await;
    }

    /// Shut down all registered connectors cleanly.
    pub async fn shutdown(&self) {
        let connectors: Vec<Arc<dyn SourceConnector>> = self
            .connectors
            .write()
            .map(|mut map| map.drain().map(|(_, c)| c).collect())
            .unwrap_or_default();
        let _ = join_all(
            connectors
                .into_iter()
                .map(|c| async move { c.close().await }),
        )
        .await;
    }

    /// Insert or replace a single [`SourceConfig`] in memory at runtime, close any replaced
    /// connector, probe the new connector, and invalidate cached results.
    pub async fn upsert_source(&self, source: SourceConfig) -> Result<SourceStatus, RegistryError> {
        let source_id = source.id.clone();
        self.config_store.upsert(source)?;

        let old_conn = self
            .connectors
            .write()
            .ok()
            .and_then(|mut map| map.remove(&source_id));
        if let Some(old) = old_conn {
            let _ = old.close().await;
        }
        if let Ok(mut st) = self.state.write() {
            st.discovered_tools.remove(&source_id);
            st.cached_schemas.remove(&source_id);
            st.degraded_sources.remove(&source_id);
        }
        self.invalidate_caches();

        if let Some(src) = self.config_store.get(&source_id) {
            self.probe_source(&src).await;
        }

        Ok(self
            .get_sources_status()
            .remove(&source_id)
            .unwrap_or(SourceStatus::Probing))
    }

    /// Remove a source from memory at runtime, close its connector, clear its state, and
    /// invalidate cached results. Returns `true` if the source existed.
    pub async fn remove_source(&self, source_id: &str) -> Result<bool, RegistryError> {
        let removed = self.config_store.remove(source_id);
        if removed.is_none() {
            return Ok(false);
        }

        let old_conn = self
            .connectors
            .write()
            .ok()
            .and_then(|mut map| map.remove(source_id));
        if let Some(old) = old_conn {
            let _ = old.close().await;
        }
        if let Ok(mut st) = self.state.write() {
            st.discovered_tools.remove(source_id);
            st.cached_schemas.remove(source_id);
            st.degraded_sources.remove(source_id);
        }
        self.invalidate_caches();
        Ok(true)
    }

    /// Atomically replace all in-memory source configurations, close old connectors, re-probe
    /// all sources in the new snapshot, and invalidate cached results.
    pub async fn reload_config(
        &self,
        new_config: ConnectionsFile,
    ) -> Result<BTreeMap<String, SourceStatus>, RegistryError> {
        self.config_store.replace_all(new_config)?;

        let old_conns: Vec<Arc<dyn SourceConnector>> = self
            .connectors
            .write()
            .map(|mut map| map.drain().map(|(_, c)| c).collect())
            .unwrap_or_default();
        let _ = join_all(
            old_conns
                .into_iter()
                .map(|c| async move { c.close().await }),
        )
        .await;

        if let Ok(mut st) = self.state.write() {
            st.discovered_tools.clear();
            st.cached_schemas.clear();
            st.degraded_sources.clear();
        }
        self.invalidate_caches();

        self.startup().await;
        Ok(self.get_sources_status())
    }

    /// Load a YAML input file from `path` and atomically reload the in-memory registry.
    pub async fn reload_from_path(
        &self,
        path: &Path,
    ) -> Result<BTreeMap<String, SourceStatus>, RegistryError> {
        let loaded = ConfigLoader::new(path).load()?;
        self.reload_config(loaded).await
    }

    fn invalidate_caches(&self) {
        if let Some(cache) = &self.cache {
            cache.invalidate_all();
        }
        if let Some(sc) = &self.snapshot_cache {
            sc.invalidate_all();
        }
    }

    async fn probe_source(&self, src: &SourceConfig) {
        let existing = self
            .connectors
            .read()
            .ok()
            .and_then(|map| map.get(&src.id).cloned());

        let connector = match existing {
            Some(c) => c,
            None => {
                match build_connector_with_extensions(
                    src,
                    self.engine_config.clone(),
                    &self.extensions,
                )
                .await
                {
                    Ok(Some(built)) => {
                        self.register_connector(src.id.clone(), Arc::clone(&built));
                        built
                    }
                    Ok(None) => {
                        if let Ok(mut st) = self.state.write() {
                            st.degraded_sources.insert(
                                src.id.clone(),
                                format!(
                                    "No connector registered for source type '{}'",
                                    src.source_type
                                ),
                            );
                            st.discovered_tools.insert(src.id.clone(), Vec::new());
                        }
                        return;
                    }
                    Err(err) => {
                        let msg = scrub_secrets(&err.to_string());
                        warn!(source_id = %src.id, error = %msg, "connector initialization failed");
                        if let Ok(mut st) = self.state.write() {
                            st.degraded_sources.insert(src.id.clone(), msg);
                            st.discovered_tools.insert(src.id.clone(), Vec::new());
                        }
                        return;
                    }
                }
            }
        };

        match connector.probe().await {
            Ok(result) => {
                let filtered_tools: Vec<ToolDescriptor> = result
                    .tools
                    .into_iter()
                    .filter(|t| is_tool_exposed(src, &t.raw_name))
                    .collect();
                let tool_count = filtered_tools.len();
                let schema_cached = result.cached_schema.is_some();

                if let Ok(mut st) = self.state.write() {
                    st.discovered_tools.insert(src.id.clone(), filtered_tools);
                    if let Some(schema) = result.cached_schema {
                        st.cached_schemas.insert(src.id.clone(), schema);
                    }
                    st.degraded_sources.remove(&src.id);
                }
                info!(
                    source_id = %src.id,
                    tools = tool_count,
                    schema_cached,
                    "source ready"
                );
            }
            Err(err) => {
                let msg = scrub_secrets(&err.to_string());
                warn!(source_id = %src.id, error = %msg, "source degraded");
                if let Ok(mut st) = self.state.write() {
                    st.degraded_sources.insert(src.id.clone(), msg);
                    st.discovered_tools.insert(src.id.clone(), Vec::new());
                }
            }
        }
    }

    /// Return current status for every configured source in the in-memory snapshot.
    pub fn get_sources_status(&self) -> BTreeMap<String, SourceStatus> {
        let snap = self.config_store.snapshot();
        let st = match self.state.read() {
            Ok(g) => g,
            Err(_) => return BTreeMap::new(),
        };
        let conns = self.connectors.read().ok();
        let mut out = BTreeMap::new();
        for (id, src) in &snap.sources {
            let status = if let Some(err) = st.degraded_sources.get(id) {
                SourceStatus::Degraded { error: err.clone() }
            } else if let Some(tools) = st.discovered_tools.get(id) {
                let has_static = src
                    .db_schema
                    .as_ref()
                    .is_some_and(|db| db.has_static_schema());
                let persistent_session = conns
                    .as_ref()
                    .and_then(|c| c.get(id))
                    .is_some_and(|c| c.is_persistent());
                SourceStatus::Ready {
                    tools: tools.len(),
                    schema_cached: has_static || st.cached_schemas.contains_key(id),
                    persistent_session,
                }
            } else {
                SourceStatus::Probing
            };
            out.insert(id.clone(), status);
        }
        out
    }

    /// Return sanitized admin summaries for all in-memory sources (no secrets).
    pub fn get_admin_sources(&self) -> Vec<AdminSourceSummary> {
        let snap = self.config_store.snapshot();
        let statuses = self.get_sources_status();
        snap.sources
            .values()
            .map(|src| AdminSourceSummary {
                id: src.id.clone(),
                name: src.name.clone().unwrap_or_else(|| src.id.clone()),
                source_type: src.source_type.clone(),
                allowed_roles: src.allowed_roles.clone(),
                status: statuses
                    .get(&src.id)
                    .cloned()
                    .unwrap_or(SourceStatus::Probing),
            })
            .collect()
    }

    /// Return sources authorized for `user`.
    pub fn get_sources_for_user(&self, user: &UserContext) -> Vec<SourceSummary> {
        let snap = self.config_store.snapshot();
        let statuses = self.get_sources_status();
        snap.sources
            .values()
            .filter(|src| can_access_source(src, user))
            .map(|src| {
                let status_str = match statuses.get(&src.id) {
                    Some(SourceStatus::Ready { .. }) => "ready",
                    Some(SourceStatus::Degraded { .. }) => "degraded",
                    _ => "probing",
                };
                SourceSummary {
                    id: src.id.clone(),
                    name: src.name.clone().unwrap_or_else(|| src.id.clone()),
                    source_type: src.source_type.clone(),
                    status: status_str.to_owned(),
                }
            })
            .collect()
    }

    /// Return discovered tools authorized for `user`.
    pub fn get_tools_for_user(
        &self,
        user: &UserContext,
        source_ids: Option<&[String]>,
    ) -> Vec<ToolDescriptor> {
        let snap = self.config_store.snapshot();
        let filter_set: Option<BTreeSet<&str>> =
            source_ids.map(|ids| ids.iter().map(String::as_str).collect());
        let Ok(st) = self.state.read() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (src_id, src) in &snap.sources {
            if let Some(allowed) = &filter_set
                && !allowed.contains(src_id.as_str())
            {
                continue;
            }
            let Some(tools) = st.discovered_tools.get(src_id) else {
                continue;
            };
            let hide_discovery = src
                .db_schema
                .as_ref()
                .is_some_and(|db| db.has_static_schema());
            for tool in tools {
                if hide_discovery && tool.raw_name == "search_objects" {
                    continue;
                }
                if can_call_tool(src, &tool.raw_name, user) {
                    out.push(tool.clone());
                }
            }
        }
        out
    }

    /// Return per-user filtered schemas across authorized sources.
    pub fn get_cached_schemas_for_user(
        &self,
        user: &UserContext,
        source_ids: Option<&[String]>,
    ) -> BTreeMap<String, Vec<Value>> {
        let snap = self.config_store.snapshot();
        let filter_set: Option<BTreeSet<&str>> =
            source_ids.map(|ids| ids.iter().map(String::as_str).collect());
        let Ok(st) = self.state.read() else {
            return BTreeMap::new();
        };
        let mut out = BTreeMap::new();
        for (src_id, src) in &snap.sources {
            if let Some(allowed) = &filter_set
                && !allowed.contains(src_id.as_str())
            {
                continue;
            }
            if !can_access_source(src, user) {
                continue;
            }
            if src
                .db_schema
                .as_ref()
                .is_some_and(|db| db.has_static_schema())
            {
                let projected = build_user_schema(src, user);
                if !projected.is_empty() {
                    let vals: Vec<Value> = projected
                        .into_iter()
                        .filter_map(|obj| serde_json::to_value(obj).ok())
                        .collect();
                    out.insert(src_id.clone(), vals);
                }
            } else if let Some(cached) = st.cached_schemas.get(src_id) {
                let allowed_objs = user_allowed_object_names(src, user);
                let filtered = filter_schema_objects(
                    cached.clone(),
                    &allowed_objs,
                    has_object_restrictions(src),
                );
                out.insert(src_id.clone(), filtered);
            }
        }
        out
    }

    async fn resolve_snapshot_key(
        &self,
        source_id: &str,
        connector: &Arc<dyn SourceConnector>,
    ) -> Option<String> {
        if let Some(sc) = &self.snapshot_cache {
            if let Some(hit) = sc.get(source_id).await {
                return hit;
            }
            let key = connector.snapshot_key().await;
            sc.insert(source_id.to_owned(), key.clone()).await;
            return key;
        }
        connector.snapshot_key().await
    }

    /// Invoke a qualified `<source_id>__<raw_name>` tool with RBAC, SQL validation,
    /// defense-in-depth column stripping, and `moka` TTL caching.
    pub async fn call_tool(
        &self,
        qualified_name: &str,
        arguments: &Map<String, Value>,
        user: &UserContext,
    ) -> Result<QueryResult, RegistryError> {
        let Some((source_id, raw_name)) = qualified_name.split_once("__") else {
            return Err(RegistryError::InvalidToolName(qualified_name.to_owned()));
        };
        let src = self
            .config_store
            .get(source_id)
            .ok_or_else(|| RegistryError::UnknownSource(source_id.to_owned()))?;

        if !can_call_tool(&src, raw_name, user) {
            return Err(RegistryError::AccessDenied(format!(
                "User '{}' is not authorized for '{}'",
                user.user_id(),
                qualified_name
            )));
        }

        let sql_text = arguments
            .get("sql")
            .or_else(|| arguments.get("query"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(sql) = sql_text {
            validate_sql_for_user(sql, &src, user)?;
        }

        let connector = self
            .connectors
            .read()
            .ok()
            .and_then(|map| map.get(source_id).cloned())
            .ok_or_else(|| RegistryError::ConnectorNotRegistered(source_id.to_owned()))?;

        let snapshot_key = self.resolve_snapshot_key(source_id, &connector).await;
        let cache_key = build_cache_key(user, qualified_name, snapshot_key, arguments);
        if let Some(cache) = &self.cache
            && let Some(hit) = cache.get(&cache_key).await
        {
            return Ok(hit);
        }

        let mut result = connector.call_tool(raw_name, arguments, user).await?;

        // Defense-in-depth filtering on discovery / SQL rows
        if has_object_restrictions(&src) && matches!(raw_name, "search_objects" | "list_tables") {
            let allowed = user_allowed_object_names(&src, user);
            result.rows = filter_schema_objects(result.rows, &allowed, true);
            result.total_rows = result.rows.len();
        } else if let Some(sql) = sql_text {
            let disallowed = disallowed_columns_for_query(sql, &src, user)?;
            if !disallowed.is_empty() {
                for row in &mut result.rows {
                    if let Value::Object(map) = row {
                        map.retain(|k, _| !disallowed.contains(&k.to_lowercase()));
                    }
                }
            }
        }

        if let Some(cache) = &self.cache {
            cache.insert(cache_key, result.clone()).await;
        }

        Ok(result)
    }

    /// Execute a governed federated SQL query across authorized DataFusion-backed sources
    /// inside a single per-request [`GovernedEngine`], pruning registration to referenced
    /// tables and zero-cloning `Arc<SourceConfig>` from the in-memory [`ConfigStore`].
    ///
    /// Tables are registered as `<source_id>_<table_name>` (and `<table_name>` when unique).
    pub async fn execute_federated_sql(
        &self,
        sql: &str,
        user: &UserContext,
    ) -> Result<QueryResult, RegistryError> {
        let mut engine = GovernedEngine::new(user.clone(), self.engine_config.clone())?;
        let snap = self.config_store.snapshot();
        let referenced: BTreeSet<String> = extract_referenced_objects(sql, None)
            .unwrap_or_default()
            .into_iter()
            .collect();

        let conns: Vec<(Arc<SourceConfig>, Arc<dyn SourceConnector>)> = {
            let guard = self.connectors.read().ok();
            snap.sources
                .values()
                .filter(|src| can_access_source(src, user))
                .filter_map(|src| {
                    guard
                        .as_ref()
                        .and_then(|m| m.get(&src.id).cloned())
                        .map(|c| (Arc::clone(src), c))
                })
                .collect()
        };

        let mut short_name_counts: HashMap<String, usize> = HashMap::new();
        for (_, conn) in &conns {
            for table_name in conn.table_providers().keys() {
                *short_name_counts.entry(table_name.clone()).or_insert(0) += 1;
            }
        }

        for (src, conn) in conns {
            let mut registered_any = false;
            for (table_name, provider) in conn.table_providers() {
                let qualified = format!("{}_{}", src.id, table_name);
                let is_unique = short_name_counts.get(&table_name).copied() == Some(1);

                // Referenced-table pruning: skip tables not mentioned in `sql`.
                if !referenced.is_empty() {
                    let q_lower = qualified.to_lowercase();
                    let t_lower = table_name.to_lowercase();
                    let matched = referenced.contains(&q_lower)
                        || (is_unique && referenced.contains(&t_lower));
                    if !matched {
                        continue;
                    }
                }

                if !registered_any {
                    if let Some((url, store)) = conn.object_store_registration() {
                        engine.register_object_store(&url, store);
                    }
                    registered_any = true;
                }

                let policy = src.policies.get(&table_name);
                let allowed_cols: Option<BTreeSet<String>> = match_db_object(&src, &table_name)
                    .filter(|obj| !obj.columns.is_empty())
                    .map(|obj| {
                        obj.columns
                            .iter()
                            .filter(|col| can_access_column(&src, obj, col, user))
                            .map(|col| col.name.clone())
                            .collect()
                    });

                engine.register_provider(
                    &qualified,
                    Arc::clone(&provider),
                    policy,
                    allowed_cols.as_ref(),
                )?;
                if is_unique {
                    engine.register_provider(
                        &table_name,
                        provider,
                        policy,
                        allowed_cols.as_ref(),
                    )?;
                }
            }
        }

        Ok(engine.execute_json(sql).await?)
    }
}

fn build_cache_key(
    user: &UserContext,
    qualified_name: &str,
    snapshot_key: Option<String>,
    arguments: &Map<String, Value>,
) -> CacheKey {
    let mut sorted_roles = user.roles().to_vec();
    sorted_roles.sort();
    let canonical_args = serde_json::to_string(&Value::Object(arguments.clone()))
        .unwrap_or_else(|_| json!({}).to_string());
    CacheKey {
        tenant_id: user.tenant_id().to_owned(),
        sorted_roles,
        qualified_name: qualified_name.to_owned(),
        snapshot_key,
        canonical_args,
    }
}
