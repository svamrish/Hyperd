//! Governed REST / HTTP API connector (`reqwest`).
//!
//! Fetches JSON payloads from configured REST endpoints and applies `TablePolicy`
//! row-level security and column masking via [`GovernedEngine`].

use std::time::Duration;

use async_trait::async_trait;
use hyperd_core::auth::UserContext;
use hyperd_core::config::SourceConfig;
use hyperd_engine::{EngineConfig, GovernedEngine, QueryResult};
use reqwest::{Client, Method};
use serde_json::{Map, Value, json};

use crate::{ConnectorError, ProbeResult, SourceConnector, ToolDescriptor};

/// Governed HTTP/REST data source connector.
pub struct RestConnector {
    source: SourceConfig,
    client: Client,
    engine_config: EngineConfig,
}

impl RestConnector {
    pub fn new(source: SourceConfig, engine_config: EngineConfig) -> Result<Self, ConnectorError> {
        let timeout = Duration::from_secs_f64(source.timeout_sec.max(0.5));
        let client = Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| ConnectorError::Other(format!("Failed to build HTTP client: {e}")))?;
        Ok(Self::with_client(source, client, engine_config))
    }

    pub fn with_client(source: SourceConfig, client: Client, engine_config: EngineConfig) -> Self {
        Self {
            source,
            client,
            engine_config,
        }
    }

    fn resolve_url(&self, arguments: &Map<String, Value>) -> Result<String, ConnectorError> {
        let base = self
            .source
            .base_url
            .as_deref()
            .or(self.source.url.as_deref())
            .ok_or_else(|| {
                ConnectorError::Other(format!(
                    "REST source '{}' requires `base_url` or `url`",
                    self.source.id
                ))
            })?;
        let endpoint = arguments
            .get("endpoint")
            .and_then(Value::as_str)
            .or(self.source.endpoint.as_deref())
            .unwrap_or("");

        if endpoint.is_empty() {
            return Ok(base.to_owned());
        }
        Ok(format!(
            "{}/{}",
            base.trim_end_matches('/'),
            endpoint.trim_start_matches('/')
        ))
    }
}

fn extract_json_rows(payload: Value) -> Vec<Value> {
    match payload {
        Value::Array(items) => items
            .into_iter()
            .map(|v| match v {
                Value::Object(_) => v,
                other => json!({ "value": other }),
            })
            .collect(),
        Value::Object(mut map) => {
            for key in ["data", "items", "results", "rows", "records"] {
                if let Some(Value::Array(items)) = map.remove(key) {
                    return extract_json_rows(Value::Array(items));
                }
            }
            vec![Value::Object(map)]
        }
        Value::Null => Vec::new(),
        other => vec![json!({ "value": other })],
    }
}

#[async_trait]
impl SourceConnector for RestConnector {
    async fn probe(&self) -> Result<ProbeResult, ConnectorError> {
        // Validate URL config at probe time without making side-effecting API calls.
        let _ = self.resolve_url(&Map::new())?;
        let tools = vec![ToolDescriptor {
            source_id: self.source.id.clone(),
            name: format!("{}__fetch", self.source.id),
            raw_name: "fetch".to_owned(),
            description: format!(
                "Fetch governed JSON records from REST source '{}'",
                self.source.name.as_deref().unwrap_or(&self.source.id)
            ),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "params": {
                        "type": "object",
                        "description": "Optional query parameters"
                    }
                }
            }),
        }];
        Ok(ProbeResult {
            tools,
            cached_schema: None,
        })
    }

    async fn call_tool(
        &self,
        raw_name: &str,
        arguments: &Map<String, Value>,
        user: &UserContext,
    ) -> Result<QueryResult, ConnectorError> {
        if raw_name != "fetch" {
            return Err(ConnectorError::UnsupportedTool {
                source_id: self.source.id.clone(),
                tool: raw_name.to_owned(),
            });
        }

        let url_str = self.resolve_url(arguments)?;
        let mut parsed_url = reqwest::Url::parse(&url_str)
            .map_err(|e| ConnectorError::Other(format!("Invalid REST URL '{url_str}': {e}")))?;
        if let Some(Value::Object(params)) = arguments.get("params") {
            let mut pairs = parsed_url.query_pairs_mut();
            for (k, v) in params {
                let s = match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                pairs.append_pair(k, &s);
            }
        }

        let method = Method::from_bytes(self.source.method.as_bytes()).map_err(|e| {
            ConnectorError::Other(format!("Invalid HTTP method '{}': {e}", self.source.method))
        })?;

        let req = self.client.request(method, parsed_url);

        let resp = req
            .send()
            .await
            .map_err(|e| ConnectorError::Other(format!("REST request failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ConnectorError::Other(format!(
                "REST source '{}' returned HTTP {}",
                self.source.id, status
            )));
        }

        let payload: Value = resp
            .json()
            .await
            .map_err(|e| ConnectorError::Other(format!("Invalid JSON from REST source: {e}")))?;
        let rows = extract_json_rows(payload);
        if rows.is_empty() {
            return Ok(QueryResult {
                rows: Vec::new(),
                total_rows: 0,
                truncated: false,
            });
        }

        // Apply TablePolicy (RLS + column redaction) via GovernedEngine when configured.
        if let Some(policy) = self.source.policies.get("fetch") {
            let mut engine = GovernedEngine::new(user.clone(), self.engine_config.clone())?;
            engine.register_json_rows("fetch_result", &rows, Some(policy), None)?;
            return Ok(engine.execute_json("SELECT * FROM fetch_result").await?);
        }

        let total_rows = rows.len();
        Ok(QueryResult {
            rows,
            total_rows,
            truncated: false,
        })
    }
}
