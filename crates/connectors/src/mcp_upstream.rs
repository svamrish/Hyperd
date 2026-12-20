//! Upstream MCP server federation connector (`rmcp` client over `stdio` and Streamable HTTP).

use async_trait::async_trait;
use hyperd_core::auth::UserContext;
use hyperd_core::config::SourceConfig;
use hyperd_engine::QueryResult;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::transport::{StreamableHttpClientTransport, TokioChildProcess};
use serde_json::{Map, Value, json};
use tokio::process::Command;

use crate::{ConnectorError, ProbeResult, SourceConnector, ToolDescriptor};

/// Federates an upstream MCP server (`mcp_stdio` or `mcp_http` / `dbhub`) under `hyperd`
/// governance, RBAC, and SQL guardrails.
pub struct McpUpstreamConnector {
    source: SourceConfig,
}

impl McpUpstreamConnector {
    pub fn new(source: SourceConfig) -> Result<Self, ConnectorError> {
        match source.source_type.as_str() {
            "mcp_stdio" => {
                if source
                    .command
                    .as_deref()
                    .is_none_or(|c| c.trim().is_empty())
                {
                    return Err(ConnectorError::Other(format!(
                        "MCP stdio source '{}' requires `command`",
                        source.id
                    )));
                }
            }
            "mcp_http" | "dbhub" => {
                if source.url.as_deref().is_none_or(|u| u.trim().is_empty()) {
                    return Err(ConnectorError::Other(format!(
                        "MCP HTTP source '{}' requires `url`",
                        source.id
                    )));
                }
            }
            other => {
                return Err(ConnectorError::Other(format!(
                    "Unsupported MCP upstream source type '{other}'"
                )));
            }
        }
        Ok(Self { source })
    }

    async fn connect_and_list(&self) -> Result<Vec<ToolDescriptor>, ConnectorError> {
        let tools = match self.source.source_type.as_str() {
            "mcp_stdio" => {
                let cmd_name = self.source.command.as_deref().unwrap_or_default();
                let mut cmd = Command::new(cmd_name);
                cmd.args(&self.source.args);
                let transport =
                    TokioChildProcess::new(cmd).map_err(|e| ConnectorError::ProbeFailed {
                        source_id: self.source.id.clone(),
                        message: e.to_string(),
                    })?;
                let client =
                    ().serve(transport)
                        .await
                        .map_err(|e| ConnectorError::ProbeFailed {
                            source_id: self.source.id.clone(),
                            message: e.to_string(),
                        })?;
                let res =
                    client
                        .list_tools(None)
                        .await
                        .map_err(|e| ConnectorError::ProbeFailed {
                            source_id: self.source.id.clone(),
                            message: e.to_string(),
                        })?;
                let _ = client.cancel().await;
                res.tools
            }
            _ => {
                let url = self.source.url.as_deref().unwrap_or_default();
                let transport = StreamableHttpClientTransport::from_uri(url);
                let client =
                    ().serve(transport)
                        .await
                        .map_err(|e| ConnectorError::ProbeFailed {
                            source_id: self.source.id.clone(),
                            message: e.to_string(),
                        })?;
                let res =
                    client
                        .list_tools(None)
                        .await
                        .map_err(|e| ConnectorError::ProbeFailed {
                            source_id: self.source.id.clone(),
                            message: e.to_string(),
                        })?;
                let _ = client.cancel().await;
                res.tools
            }
        };

        Ok(tools
            .into_iter()
            .map(|t| ToolDescriptor {
                source_id: self.source.id.clone(),
                name: format!("{}__{}", self.source.id, t.name),
                raw_name: t.name.into_owned(),
                description: t.description.map(|d| d.into_owned()).unwrap_or_default(),
                input_schema: Value::Object((*t.input_schema).clone()),
            })
            .collect())
    }

    async fn connect_and_call(
        &self,
        raw_name: &str,
        arguments: &Map<String, Value>,
    ) -> Result<CallToolResult, ConnectorError> {
        let params =
            CallToolRequestParams::new(raw_name.to_owned()).with_arguments(arguments.clone());

        match self.source.source_type.as_str() {
            "mcp_stdio" => {
                let cmd_name = self.source.command.as_deref().unwrap_or_default();
                let mut cmd = Command::new(cmd_name);
                cmd.args(&self.source.args);
                let transport = TokioChildProcess::new(cmd)
                    .map_err(|e| ConnectorError::Other(e.to_string()))?;
                let client =
                    ().serve(transport)
                        .await
                        .map_err(|e| ConnectorError::Other(e.to_string()))?;
                let res = client
                    .call_tool(params)
                    .await
                    .map_err(|e| ConnectorError::Other(e.to_string()))?;
                let _ = client.cancel().await;
                Ok(res)
            }
            _ => {
                let url = self.source.url.as_deref().unwrap_or_default();
                let transport = StreamableHttpClientTransport::from_uri(url);
                let client =
                    ().serve(transport)
                        .await
                        .map_err(|e| ConnectorError::Other(e.to_string()))?;
                let res = client
                    .call_tool(params)
                    .await
                    .map_err(|e| ConnectorError::Other(e.to_string()))?;
                let _ = client.cancel().await;
                Ok(res)
            }
        }
    }
}

fn parse_mcp_result(res: CallToolResult) -> Result<QueryResult, ConnectorError> {
    let text: String = res
        .content
        .into_iter()
        .filter_map(|c| c.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n");

    if res.is_error == Some(true) {
        return Err(ConnectorError::Other(if text.is_empty() {
            "Upstream MCP tool returned an error".to_owned()
        } else {
            text
        }));
    }

    if text.trim().is_empty() {
        return Ok(QueryResult {
            rows: Vec::new(),
            total_rows: 0,
            truncated: false,
        });
    }

    let rows = match serde_json::from_str::<Value>(&text) {
        Ok(Value::Array(items)) => items,
        Ok(Value::Object(mut map)) => {
            if map.get("success") == Some(&Value::Bool(false))
                && let Some(err) = map.get("error").and_then(Value::as_str)
            {
                return Err(ConnectorError::Other(err.to_owned()));
            }
            if let Some(Value::Array(items)) = map.remove("rows").or_else(|| map.remove("data")) {
                items
            } else {
                vec![Value::Object(map)]
            }
        }
        Ok(other) => vec![json!({ "value": other })],
        Err(_) => vec![json!({ "text": text })],
    };

    let total_rows = rows.len();
    Ok(QueryResult {
        rows,
        total_rows,
        truncated: false,
    })
}

#[async_trait]
impl SourceConnector for McpUpstreamConnector {
    async fn probe(&self) -> Result<ProbeResult, ConnectorError> {
        let tools = self.connect_and_list().await?;
        Ok(ProbeResult {
            tools,
            cached_schema: None,
        })
    }

    async fn call_tool(
        &self,
        raw_name: &str,
        arguments: &Map<String, Value>,
        _user: &UserContext,
    ) -> Result<QueryResult, ConnectorError> {
        let res = self.connect_and_call(raw_name, arguments).await?;
        parse_mcp_result(res)
    }
}
