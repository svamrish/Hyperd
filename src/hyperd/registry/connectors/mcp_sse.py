from __future__ import annotations

import asyncio
from typing import Any

from mcp import ClientSession
from mcp.client.sse import sse_client

from hyperd.auth import UserContext
from hyperd.registry.connectors.base import BaseMcpConnector
from hyperd.registry.models import ProbeResult


class McpSseConnector(BaseMcpConnector):
    """Connector for MCP over HTTP SSE (mcp_http, dbhub)."""

    async def probe(self) -> ProbeResult:
        url = self._require_url()
        async with asyncio.timeout(self._source.timeout_sec):
            async with sse_client(url) as (read, write):
                async with ClientSession(read, write) as session:
                    return await self._probe_session(session)

    async def call_tool(
        self,
        raw_name: str,
        arguments: dict[str, Any],
        user: UserContext,
    ) -> list[dict[str, Any]]:
        url = self._require_url()
        async with asyncio.timeout(self._source.timeout_sec):
            async with sse_client(url) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool(raw_name, arguments)
                    return self._response_parser.extract_rows(result)

    def _require_url(self) -> str:
        if self._source.url is None:
            raise ValueError(f"Source {self._source.id} requires a URL")
        return self._source.url
