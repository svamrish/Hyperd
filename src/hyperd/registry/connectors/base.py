from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from mcp import ClientSession

from hyperd.auth import UserContext
from hyperd.registry.authorization import AllowBlockToolFilter
from hyperd.registry.mcp_parsing import JsonMcpResponseParser, SearchObjectsSchemaExtractor
from hyperd.registry.models import ProbeResult, SourceConfig
from hyperd.registry.protocols import McpResponseParser, SchemaExtractor, ToolFilter


class BaseMcpConnector(ABC):
    """Shared MCP session initialization, tool filtering, and schema extraction."""

    def __init__(
        self,
        source: SourceConfig,
        *,
        tool_filter: ToolFilter | None = None,
        response_parser: McpResponseParser | None = None,
        schema_extractor: SchemaExtractor | None = None,
    ) -> None:
        self._source = source
        self._tool_filter = tool_filter or AllowBlockToolFilter()
        self._response_parser = response_parser or JsonMcpResponseParser()
        self._schema_extractor = schema_extractor or SearchObjectsSchemaExtractor(
            self._response_parser
        )

    @property
    def is_persistent(self) -> bool:
        return False

    async def _probe_session(self, session: ClientSession) -> ProbeResult:
        await session.initialize()
        res = await session.list_tools()
        tools = self._tool_filter.filter_tools(self._source, res.tools)
        cached_schema = await self._schema_extractor.extract(
            session, self._source, tools
        )
        return ProbeResult(tools=tools, cached_schema=cached_schema)

    @abstractmethod
    async def probe(self) -> ProbeResult: ...

    @abstractmethod
    async def call_tool(
        self,
        raw_name: str,
        arguments: dict[str, Any],
        user: UserContext,
    ) -> list[dict[str, Any]]: ...

    async def close(self) -> None:
        return None
