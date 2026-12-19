from __future__ import annotations

import asyncio
import os
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from hyperd.auth import UserContext
from hyperd.registry.connectors.base import BaseMcpConnector
from hyperd.registry.models import ProbeResult, SourceConfig
from hyperd.registry.protocols import McpResponseParser, SchemaExtractor, ToolFilter


class McpStdioConnector(BaseMcpConnector):
    """Connector for MCP over stdio, supporting both ephemeral and persistent sessions."""

    def __init__(
        self,
        source: SourceConfig,
        *,
        tool_filter: ToolFilter | None = None,
        response_parser: McpResponseParser | None = None,
        schema_extractor: SchemaExtractor | None = None,
    ) -> None:
        super().__init__(
            source,
            tool_filter=tool_filter,
            response_parser=response_parser,
            schema_extractor=schema_extractor,
        )
        self._session: ClientSession | None = None
        self._close_event: asyncio.Event | None = None
        self._session_task: asyncio.Task[None] | None = None
        self._lock = asyncio.Lock()

    @property
    def is_persistent(self) -> bool:
        return self._session is not None

    async def probe(self) -> ProbeResult:
        if self._source.persistent_session:
            async with self._lock:
                session = await self._start_persistent_session()
                try:
                    async with asyncio.timeout(self._source.timeout_sec):
                        return await self._probe_session(session)
                except BaseException:
                    await self.close()
                    raise

        params = self._build_stdio_params()
        async with stdio_client(params) as (read, write):
            async with asyncio.timeout(self._source.timeout_sec):
                async with ClientSession(read, write) as session:
                    return await self._probe_session(session)

    async def _start_persistent_session(self) -> ClientSession:
        """Starts stdio_client + ClientSession inside a dedicated owner task so anyio
        cancel scopes are always entered and exited in the exact same asyncio task.
        """
        await self.close()
        params = self._build_stdio_params()
        loop = asyncio.get_running_loop()
        ready: asyncio.Future[ClientSession] = loop.create_future()
        close_event = asyncio.Event()

        async def _session_owner() -> None:
            try:
                async with stdio_client(params) as (read, write):
                    async with ClientSession(read, write) as session:
                        if not ready.done():
                            ready.set_result(session)
                        await close_event.wait()
            except BaseException as exc:
                if not ready.done():
                    ready.set_exception(exc)

        task = asyncio.create_task(_session_owner())
        self._close_event = close_event
        self._session_task = task
        try:
            async with asyncio.timeout(self._source.timeout_sec):
                session = await ready
        except BaseException:
            await self.close()
            raise

        self._session = session
        return session

    async def _open_persistent_session(self) -> ClientSession:
        session = await self._start_persistent_session()
        try:
            async with asyncio.timeout(self._source.timeout_sec):
                await session.initialize()
        except BaseException:
            await self.close()
            raise
        return session

    async def call_tool(
        self,
        raw_name: str,
        arguments: dict[str, Any],
        user: UserContext,
    ) -> list[dict[str, Any]]:
        if self._source.persistent_session:
            async with self._lock:
                result: Any = None
                for attempt in range(2):
                    try:
                        if self._session is None or (
                            self._session_task is not None and self._session_task.done()
                        ):
                            await self._open_persistent_session()
                        assert self._session is not None
                        async with asyncio.timeout(self._source.timeout_sec):
                            result = await self._session.call_tool(raw_name, arguments)
                        break
                    except Exception:
                        await self.close()
                        if attempt == 1:
                            raise
            # Parse tool response outside the transport reconnect block so SQL/domain errors
            # do not tear down a healthy persistent MCP session.
            return self._response_parser.extract_rows(result)

        params = self._build_stdio_params()
        async with stdio_client(params) as (read, write):
            async with asyncio.timeout(self._source.timeout_sec):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool(raw_name, arguments)
        return self._response_parser.extract_rows(result)

    async def close(self) -> None:
        self._session = None
        close_event = self._close_event
        task = self._session_task
        self._close_event = None
        self._session_task = None
        if close_event is not None:
            close_event.set()
        if task is not None and not task.done():
            try:
                await asyncio.wait_for(task, timeout=5.0)
            except BaseException:
                task.cancel()
                try:
                    await task
                except BaseException:
                    pass

    def _build_stdio_params(self) -> StdioServerParameters:
        if self._source.command is None:
            raise ValueError(f"Source {self._source.id} requires a command")
        return StdioServerParameters(
            command=self._source.command,
            args=self._source.args,
            env=dict(os.environ),
        )
