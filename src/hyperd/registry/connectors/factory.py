from __future__ import annotations

from collections.abc import Callable

import httpx

from hyperd.registry.authorization import AllowBlockToolFilter
from hyperd.registry.connectors.mcp_sse import McpSseConnector
from hyperd.registry.connectors.mcp_stdio import McpStdioConnector
from hyperd.registry.connectors.rest import RestSourceConnector
from hyperd.registry.mcp_parsing import JsonMcpResponseParser, SearchObjectsSchemaExtractor
from hyperd.registry.models import SourceConfig
from hyperd.registry.protocols import (
    McpResponseParser,
    SchemaExtractor,
    SourceConnector,
    ToolFilter,
)

ConnectorBuilder = Callable[[SourceConfig], SourceConnector]


class DefaultConnectorFactory:
    """Extensible factory mapping source types to SourceConnector builders (OCP)."""

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        tool_filter: ToolFilter | None = None,
        response_parser: McpResponseParser | None = None,
        schema_extractor: SchemaExtractor | None = None,
    ) -> None:
        self._http_client = http_client
        self._tool_filter = tool_filter or AllowBlockToolFilter()
        self._response_parser = response_parser or JsonMcpResponseParser()
        self._schema_extractor = schema_extractor or SearchObjectsSchemaExtractor(
            self._response_parser
        )
        self._builders: dict[str, ConnectorBuilder] = {
            "rest": self._build_rest,
            "mcp_http": self._build_sse,
            "dbhub": self._build_sse,
            "mcp_stdio": self._build_stdio,
        }

    def register(self, source_type: str, builder: ConnectorBuilder) -> None:
        """Register a custom connector builder without modifying factory code."""
        self._builders[source_type] = builder

    def create(self, source: SourceConfig) -> SourceConnector:
        builder = self._builders.get(source.type)
        if builder is None:
            raise ValueError(f"Unsupported source type: {source.type}")
        return builder(source)

    def _build_rest(self, source: SourceConfig) -> SourceConnector:
        return RestSourceConnector(source, http_client=self._http_client)

    def _build_sse(self, source: SourceConfig) -> SourceConnector:
        return McpSseConnector(
            source,
            tool_filter=self._tool_filter,
            response_parser=self._response_parser,
            schema_extractor=self._schema_extractor,
        )

    def _build_stdio(self, source: SourceConfig) -> SourceConnector:
        return McpStdioConnector(
            source,
            tool_filter=self._tool_filter,
            response_parser=self._response_parser,
            schema_extractor=self._schema_extractor,
        )
