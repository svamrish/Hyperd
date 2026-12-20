//! Model Context Protocol (`rmcp`) server handler exposing `hyperd` as a single governed
//! endpoint over both Streamable HTTP (per-request JWT) and `stdio`.

use std::sync::Arc;
use std::time::Instant;

use hyperd_core::auth::UserContext;
use hyperd_core::config::scrub_secrets;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
use serde_json::{Map, Value, json};

use crate::audit::record_audit;
use crate::registry::{RegistryError, UnifiedRegistry};

/// `rmcp` [`ServerHandler`] backed by a shared [`UnifiedRegistry`].
///
/// In Streamable HTTP mode, caller identity is resolved per request from the `UserContext`
/// injected into `http::request::Parts` by the JWT middleware. In `stdio` mode, `static_user`
/// provides the caller identity.
#[derive(Clone)]
pub struct HyperdMcpServer {
    registry: Arc<UnifiedRegistry>,
    static_user: Option<UserContext>,
}

impl HyperdMcpServer {
    /// Create a server for multi-tenant Streamable HTTP (requires JWT middleware to attach
    /// [`UserContext`] to each request).
    pub fn new_http(registry: Arc<UnifiedRegistry>) -> Self {
        Self {
            registry,
            static_user: None,
        }
    }

    /// Create a server for `stdio` transport with a fixed caller [`UserContext`].
    pub fn new_stdio(registry: Arc<UnifiedRegistry>, user: UserContext) -> Self {
        Self {
            registry,
            static_user: Some(user),
        }
    }

    fn resolve_user(&self, context: &RequestContext<RoleServer>) -> Result<UserContext, McpError> {
        if let Some(parts) = context.extensions.get::<http::request::Parts>()
            && let Some(user) = parts.extensions.get::<UserContext>()
        {
            return Ok(user.clone());
        }
        if let Some(user) = &self.static_user {
            return Ok(user.clone());
        }
        Err(McpError::invalid_request(
            "Unauthenticated request: missing caller UserContext.",
            None,
        ))
    }

    fn builtin_tools(&self) -> Vec<Tool> {
        let mut execute_sql_props = json!({
            "sql": { "type": "string", "description": "Read-only SQL SELECT query" },
            "source_id": {
                "type": "string",
                "description": "Optional target source ID; omit for cross-source federated query"
            },
            "format": {
                "type": "string",
                "enum": ["json", "columnar"],
                "description": "Optional response layout: 'json' (row objects, default) or 'columnar' ({columns, rows})"
            }
        });
        if self.registry.extensions().is_enabled("lakehouse")
            && let Value::Object(ref mut props) = execute_sql_props
        {
            props.insert(
                "version".to_owned(),
                json!({
                    "type": "integer",
                    "description": "Optional Delta Lake version for role-gated time travel"
                }),
            );
            props.insert(
                "snapshot_id".to_owned(),
                json!({
                    "type": "integer",
                    "description": "Optional Apache Iceberg snapshot ID for role-gated time travel"
                }),
            );
            props.insert(
                "as_of_timestamp_ms".to_owned(),
                json!({
                    "type": "integer",
                    "description": "Optional epoch-ms timestamp for role-gated time travel"
                }),
            );
        }

        let mut tools = vec![
            make_tool(
                "list_sources",
                "List data sources authorized for the current caller along with live readiness status.",
                json!({ "type": "object", "properties": {} }),
            ),
            make_tool(
                "get_schema",
                "Return RBAC-filtered schemas (tables, views, and permitted columns) for one or all authorized sources.",
                json!({
                    "type": "object",
                    "properties": {
                        "source_id": {
                            "type": "string",
                            "description": "Optional source ID to filter schemas"
                        }
                    }
                }),
            ),
            make_tool(
                "execute_sql",
                "Execute a governed, read-only SQL SELECT query against a single source (when source_id is given) or federated across authorized sources.",
                json!({
                    "type": "object",
                    "properties": execute_sql_props,
                    "required": ["sql"]
                }),
            ),
            make_tool(
                "list_files",
                "List governed files inside an authorized filesystem or mounted file-share source.",
                json!({
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "Target file/share source ID" },
                        "prefix": { "type": "string", "description": "Optional relative directory prefix" }
                    },
                    "required": ["source_id"]
                }),
            ),
            make_tool(
                "read_file",
                "Read a governed file from an authorized filesystem or mounted file-share source.",
                json!({
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "Target file/share source ID" },
                        "path": { "type": "string", "description": "Relative path within the confined storage root" },
                        "max_bytes": { "type": "integer", "description": "Optional byte cap" }
                    },
                    "required": ["source_id", "path"]
                }),
            ),
        ];

        for ext_tool in self.registry.extensions().extra_mcp_tools() {
            tools.push(make_tool(
                ext_tool.name,
                ext_tool.description,
                ext_tool.input_schema,
            ));
        }

        tools
    }
}

fn make_tool(name: &'static str, description: &'static str, schema: Value) -> Tool {
    let map = match schema {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    Tool::new(name, description, Arc::new(map))
}

fn json_tool_result(val: &impl serde::Serialize) -> Result<CallToolResponse, McpError> {
    let text = serde_json::to_string(val)
        .map_err(|err| McpError::internal_error(err.to_string(), None))?;
    Ok(CallToolResponse::Complete(CallToolResult::success(vec![
        ContentBlock::text(text),
    ])))
}

fn registry_err_to_mcp(err: RegistryError) -> McpError {
    match err {
        RegistryError::AccessDenied(msg) => McpError::invalid_request(scrub_secrets(&msg), None),
        RegistryError::Policy(p) => McpError::invalid_request(scrub_secrets(&p.to_string()), None),
        RegistryError::InvalidToolName(msg) | RegistryError::UnknownSource(msg) => {
            McpError::invalid_params(scrub_secrets(&msg), None)
        }
        other => McpError::internal_error(scrub_secrets(&other.to_string()), None),
    }
}

impl ServerHandler for HyperdMcpServer {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::default();
        info.server_info = Implementation::new("hyperd", env!("CARGO_PKG_VERSION"));
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info.instructions = Some(
            "hyperd is a single governed MCP endpoint unifying relational databases, APIs, files, and lakehouse tables under RBAC, RLS, and read-only SQL guardrails."
                .to_owned(),
        );
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let user = self.resolve_user(&context)?;
        let mut tools = self.builtin_tools();

        for desc in self.registry.get_tools_for_user(&user, None) {
            let schema_map = match desc.input_schema {
                Value::Object(m) => m,
                _ => Map::new(),
            };
            tools.push(Tool::new(desc.name, desc.description, Arc::new(schema_map)));
        }

        Ok(ListToolsResult {
            tools,
            ..ListToolsResult::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let user = self.resolve_user(&context)?;
        let args = request.arguments.unwrap_or_default();
        let tool_name = request.name.as_ref();
        let started = Instant::now();
        let source_id_opt = args
            .get("source_id")
            .and_then(Value::as_str)
            .or_else(|| tool_name.split_once("__").map(|(s, _)| s));

        match tool_name {
            "list_sources" => {
                let sources = self.registry.get_sources_for_user(&user);
                record_audit(
                    &user,
                    tool_name,
                    None,
                    Some(sources.len()),
                    Some(false),
                    started.elapsed().as_millis() as u64,
                    "ok",
                    None,
                );
                json_tool_result(&json!({ "sources": sources }))
            }
            "get_schema" => {
                let filter = args
                    .get("source_id")
                    .and_then(Value::as_str)
                    .map(|s| vec![s.to_owned()]);
                let schemas = self
                    .registry
                    .get_cached_schemas_for_user(&user, filter.as_deref());
                record_audit(
                    &user,
                    tool_name,
                    source_id_opt,
                    Some(schemas.len()),
                    Some(false),
                    started.elapsed().as_millis() as u64,
                    "ok",
                    None,
                );
                json_tool_result(&json!({ "schemas": schemas }))
            }
            "execute_sql" => {
                let sql = args.get("sql").and_then(Value::as_str).ok_or_else(|| {
                    McpError::invalid_params("Missing required 'sql' string.", None)
                })?;

                let result = if let Some(source_id) = args.get("source_id").and_then(Value::as_str)
                {
                    let qualified = format!("{source_id}__execute_sql");
                    let mut sql_args = Map::new();
                    sql_args.insert("sql".to_owned(), Value::String(sql.to_owned()));
                    for key in [
                        "version",
                        "snapshot_id",
                        "as_of_timestamp_ms",
                        "as_of_timestamp",
                    ] {
                        if let Some(val) = args.get(key) {
                            sql_args.insert(key.to_owned(), val.clone());
                        }
                    }
                    self.registry.call_tool(&qualified, &sql_args, &user).await
                } else {
                    self.registry.execute_federated_sql(sql, &user).await
                };

                let use_columnar = args
                    .get("format")
                    .and_then(Value::as_str)
                    .is_some_and(|f| f.eq_ignore_ascii_case("columnar"));

                let elapsed = started.elapsed().as_millis() as u64;
                match result {
                    Ok(res) => {
                        record_audit(
                            &user,
                            tool_name,
                            source_id_opt,
                            Some(res.rows.len()),
                            Some(res.truncated),
                            elapsed,
                            "ok",
                            None,
                        );
                        if use_columnar {
                            json_tool_result(&res.to_columnar())
                        } else {
                            json_tool_result(&res)
                        }
                    }
                    Err(err) => {
                        let outcome = match err {
                            RegistryError::AccessDenied(_) | RegistryError::Policy(_) => "denied",
                            _ => "error",
                        };
                        record_audit(
                            &user,
                            tool_name,
                            source_id_opt,
                            None,
                            None,
                            elapsed,
                            outcome,
                            Some(&err.to_string()),
                        );
                        Err(registry_err_to_mcp(err))
                    }
                }
            }
            "list_snapshots" => {
                if !self.registry.extensions().is_enabled("lakehouse") {
                    return Err(McpError::invalid_params(
                        "Tool 'list_snapshots' requires the 'lakehouse' extension (`--enable lakehouse`).",
                        None,
                    ));
                }
                let source_id = args
                    .get("source_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        McpError::invalid_params("Missing required 'source_id' string.", None)
                    })?;
                let qualified = format!("{source_id}__list_snapshots");
                let elapsed = started.elapsed().as_millis() as u64;
                match self.registry.call_tool(&qualified, &args, &user).await {
                    Ok(res) => {
                        record_audit(
                            &user,
                            tool_name,
                            Some(source_id),
                            Some(res.rows.len()),
                            Some(res.truncated),
                            elapsed,
                            "ok",
                            None,
                        );
                        json_tool_result(&res)
                    }
                    Err(err) => {
                        let outcome = match err {
                            RegistryError::AccessDenied(_) | RegistryError::Policy(_) => "denied",
                            _ => "error",
                        };
                        record_audit(
                            &user,
                            tool_name,
                            Some(source_id),
                            None,
                            None,
                            elapsed,
                            outcome,
                            Some(&err.to_string()),
                        );
                        Err(registry_err_to_mcp(err))
                    }
                }
            }
            "list_files" | "read_file" => {
                let source_id = args
                    .get("source_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        McpError::invalid_params("Missing required 'source_id' string.", None)
                    })?;
                let qualified = format!("{source_id}__{tool_name}");
                let elapsed = started.elapsed().as_millis() as u64;
                match self.registry.call_tool(&qualified, &args, &user).await {
                    Ok(res) => {
                        record_audit(
                            &user,
                            tool_name,
                            Some(source_id),
                            Some(res.rows.len()),
                            Some(res.truncated),
                            elapsed,
                            "ok",
                            None,
                        );
                        json_tool_result(&res)
                    }
                    Err(err) => {
                        let outcome = match err {
                            RegistryError::AccessDenied(_) | RegistryError::Policy(_) => "denied",
                            _ => "error",
                        };
                        record_audit(
                            &user,
                            tool_name,
                            Some(source_id),
                            None,
                            None,
                            elapsed,
                            outcome,
                            Some(&err.to_string()),
                        );
                        Err(registry_err_to_mcp(err))
                    }
                }
            }
            qualified if qualified.contains("__") => {
                let elapsed = started.elapsed().as_millis() as u64;
                match self.registry.call_tool(qualified, &args, &user).await {
                    Ok(res) => {
                        record_audit(
                            &user,
                            qualified,
                            source_id_opt,
                            Some(res.rows.len()),
                            Some(res.truncated),
                            elapsed,
                            "ok",
                            None,
                        );
                        json_tool_result(&res)
                    }
                    Err(err) => {
                        let outcome = match err {
                            RegistryError::AccessDenied(_) | RegistryError::Policy(_) => "denied",
                            _ => "error",
                        };
                        record_audit(
                            &user,
                            qualified,
                            source_id_opt,
                            None,
                            None,
                            elapsed,
                            outcome,
                            Some(&err.to_string()),
                        );
                        Err(registry_err_to_mcp(err))
                    }
                }
            }
            unknown => Err(McpError::invalid_params(
                format!("Unknown tool: {unknown}"),
                None,
            )),
        }
    }
}
