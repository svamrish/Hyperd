from __future__ import annotations

import asyncio
from typing import Any

import httpx

from hyperd.auth import UserContext
from hyperd.registry.models import ProbeResult, SourceConfig


class RestSourceConnector:
    """Connector for HTTP REST data sources."""

    def __init__(
        self,
        source: SourceConfig,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._source = source
        self._owns_client = http_client is None
        self._http = http_client or httpx.AsyncClient()

    @property
    def is_persistent(self) -> bool:
        return False

    async def probe(self) -> ProbeResult:
        tool = {
            "source_id": self._source.id,
            "name": f"{self._source.id}__fetch",
            "raw_name": "fetch",
            "description": f"REST {self._source.method} {self._source.base_url}{self._source.endpoint}",
            "input_schema": {
                "type": "object",
                "properties": {"params": {"type": "object"}},
            },
        }
        return ProbeResult(tools=[tool])

    async def call_tool(
        self,
        raw_name: str,
        arguments: dict[str, Any],
        user: UserContext,
    ) -> list[dict[str, Any]]:
        async with asyncio.timeout(self._source.timeout_sec):
            resp = await self._http.request(
                self._source.method,
                f"{self._source.base_url}{self._source.endpoint}",
                params=arguments.get("params", {}),
                headers={
                    "X-Tenant-ID": user.tenant_id,
                    "X-User-ID": user.user_id,
                },
                timeout=self._source.timeout_sec,
            )
            resp.raise_for_status()
            payload = resp.json()
            if isinstance(payload, list):
                return payload
            return payload.get("data", [payload])

    async def close(self) -> None:
        if self._owns_client:
            await self._http.aclose()
