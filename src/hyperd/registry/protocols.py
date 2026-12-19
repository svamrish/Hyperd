from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from mcp import ClientSession

from hyperd.auth import UserContext
from hyperd.registry.models import ConnectionsFile, ProbeResult, SourceConfig


@runtime_checkable
class ConfigLoader(Protocol):
    def load(self) -> ConnectionsFile: ...


@runtime_checkable
class ToolAuthorizer(Protocol):
    def can_access_source(self, source: SourceConfig, user: UserContext) -> bool: ...

    def can_call_tool(
        self, source: SourceConfig, raw_tool_name: str, user: UserContext
    ) -> bool: ...


@runtime_checkable
class ToolFilter(Protocol):
    def filter_tools(
        self, source: SourceConfig, raw_tools: list[Any]
    ) -> list[dict[str, Any]]: ...


@runtime_checkable
class McpResponseParser(Protocol):
    def extract_rows(self, mcp_result: Any) -> list[dict[str, Any]]: ...


@runtime_checkable
class SchemaExtractor(Protocol):
    async def extract(
        self,
        session: ClientSession,
        source: SourceConfig,
        discovered_tools: list[dict[str, Any]],
    ) -> list[dict[str, Any]] | None: ...


@runtime_checkable
class SourceConnector(Protocol):
    @property
    def is_persistent(self) -> bool: ...

    async def probe(self) -> ProbeResult: ...

    async def call_tool(
        self,
        raw_name: str,
        arguments: dict[str, Any],
        user: UserContext,
    ) -> list[dict[str, Any]]: ...

    async def close(self) -> None: ...


@runtime_checkable
class ConnectorFactory(Protocol):
    def create(self, source: SourceConfig) -> SourceConnector: ...
