//! Unified source registry coordinating probing, authorization, schema projection,
//! cross-source federated queries, and `moka` TTL caching.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use futures::future::join_all;
use hyperd_connectors::{ConnectorError, SourceConnector, ToolDescriptor};
use hyperd_core::auth::UserContext;
use hyperd_core::config::{ConnectionsFile, SourceConfig, scrub_secrets};
use hyperd_core::policy::{
    PolicyError, build_user_schema, can_access_column, can_access_source, can_call_tool,
    disallowed_columns_for_query, filter_schema_objects, has_object_restrictions, is_tool_exposed,
    match_db_object, user_allowed_object_names, validate_sql_for_user,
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

/// Coordinates source lifecycle, RBAC authorization, discovery, federation, and TTL caching.
pub struct UnifiedRegistry {
    sources: BTreeMap<String, SourceConfig>,
    connectors: RwLock<HashMap<String, Arc<dyn SourceConnector>>>,
    state: RwLock<RegistryState>,
    cache: Option<Cache<CacheKey, QueryResult>>,
    engine_config: EngineConfig,
}

impl UnifiedRegistry {
    /// Create a registry from a validated [`ConnectionsFile`].
    pub fn new(config: ConnectionsFile) -> Self {
        Self::with_options(
            config,
            Duration::from_secs(60),
            128,
            EngineConfig::default(),
        )
    }

    /// Create a registry with explicit cache TTL, max entries, and engine config.
    pub fn with_options(
        config: ConnectionsFile,
        cache_ttl: Duration,
        cache_max_entries: u64,
        engine_config: EngineConfig,
    ) -> Self {
        let sources = config
            .sources
            .into_iter()
            .map(|s| (s.id.clone(), s))
            .collect();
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
            sources,
            connectors: RwLock::new(HashMap::new()),
            state: RwLock::new(RegistryState {
                discovered_tools: HashMap::new(),
                cached_schemas: HashMap::new(),
                degraded_sources: HashMap::new(),
            }),
            cache,
            engine_config,
        }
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

    pub fn sources(&self) -> &BTreeMap<String, SourceConfig> {
        &self.sources
    }

    /// Concurrently probe all configured sources. Failures mark a source as `Degraded`
    /// without aborting startup of healthy sources.
    pub async fn startup(&self) {
        let futures: Vec<_> = self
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

    async fn probe_source(&self, src: &SourceConfig) {
        let existing = self
            .connectors
            .read()
            .ok()
            .and_then(|map| map.get(&src.id).cloned());

        let connector = match existing {
            Some(c) => c,
            None => match hyperd_connectors::build_connector(src, self.engine_config.clone()).await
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
            },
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

    /// Return current status for every configured source.
    pub fn get_sources_status(&self) -> BTreeMap<String, SourceStatus> {
        let st = match self.state.read() {
            Ok(g) => g,
            Err(_) => return BTreeMap::new(),
        };
        let conns = self.connectors.read().ok();
        let mut out = BTreeMap::new();
        for (id, src) in &self.sources {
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

    /// Return sources authorized for `user`.
    pub fn get_sources_for_user(&self, user: &UserContext) -> Vec<SourceSummary> {
        let statuses = self.get_sources_status();
        self.sources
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
        let filter_set: Option<BTreeSet<&str>> =
            source_ids.map(|ids| ids.iter().map(String::as_str).collect());
        let Ok(st) = self.state.read() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (src_id, src) in &self.sources {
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
        let filter_set: Option<BTreeSet<&str>> =
            source_ids.map(|ids| ids.iter().map(String::as_str).collect());
        let Ok(st) = self.state.read() else {
            return BTreeMap::new();
        };
        let mut out = BTreeMap::new();
        for (src_id, src) in &self.sources {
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
            .sources
            .get(source_id)
            .ok_or_else(|| RegistryError::UnknownSource(source_id.to_owned()))?;

        if !can_call_tool(src, raw_name, user) {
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
            validate_sql_for_user(sql, src, user)?;
        }

        let connector = self
            .connectors
            .read()
            .ok()
            .and_then(|map| map.get(source_id).cloned())
            .ok_or_else(|| RegistryError::ConnectorNotRegistered(source_id.to_owned()))?;

        let snapshot_key = connector.snapshot_key().await;
        let cache_key = build_cache_key(user, qualified_name, snapshot_key, arguments);
        if let Some(cache) = &self.cache
            && let Some(hit) = cache.get(&cache_key).await
        {
            return Ok(hit);
        }

        let mut result = connector.call_tool(raw_name, arguments, user).await?;

        // Defense-in-depth filtering on discovery / SQL rows
        if has_object_restrictions(src) && matches!(raw_name, "search_objects" | "list_tables") {
            let allowed = user_allowed_object_names(src, user);
            result.rows = filter_schema_objects(result.rows, &allowed, true);
            result.total_rows = result.rows.len();
        } else if let Some(sql) = sql_text {
            let disallowed = disallowed_columns_for_query(sql, src, user)?;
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

    /// Execute a governed federated SQL query across all authorized DataFusion-backed sources
    /// inside a single per-request [`GovernedEngine`].
    ///
    /// Tables are registered as `<source_id>_<table_name>` (and `<table_name>` when unique).
    pub async fn execute_federated_sql(
        &self,
        sql: &str,
        user: &UserContext,
    ) -> Result<QueryResult, RegistryError> {
        let mut engine = GovernedEngine::new(user.clone(), self.engine_config.clone())?;

        let conns: Vec<(SourceConfig, Arc<dyn SourceConnector>)> = {
            let guard = self.connectors.read().ok();
            self.sources
                .values()
                .filter(|src| can_access_source(src, user))
                .filter_map(|src| {
                    guard
                        .as_ref()
                        .and_then(|m| m.get(&src.id).cloned())
                        .map(|c| (src.clone(), c))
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
            for (table_name, provider) in conn.table_providers() {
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

                let qualified = format!("{}_{}", src.id, table_name);
                engine.register_provider(
                    &qualified,
                    Arc::clone(&provider),
                    policy,
                    allowed_cols.as_ref(),
                )?;
                if short_name_counts.get(&table_name).copied() == Some(1) {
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
