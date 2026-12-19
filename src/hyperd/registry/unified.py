from __future__ import annotations

import asyncio
from collections import OrderedDict
import json
import logging
import time
from typing import Any

from hyperd.auth import UserContext
from hyperd.registry.authorization import RoleBasedToolAuthorizer
from hyperd.registry.config_loader import YamlConfigLoader
from hyperd.registry.connectors.factory import DefaultConnectorFactory
from hyperd.registry.models import SourceConfig
from hyperd.registry.object_filter import (
    build_user_schema_from_db_config,
    filter_rows_for_user,
    filter_schema_objects,
    get_user_allowed_object_names,
    has_object_restrictions,
    validate_sql_for_user,
)
from hyperd.registry.protocols import (
    ConfigLoader,
    ConnectorFactory,
    SourceConnector,
    ToolAuthorizer,
)

logger = logging.getLogger(__name__)


class UnifiedRegistry:
    """Coordinates source lifecycle, authorization, discovery, and tool execution."""

    def __init__(
        self,
        config_path: str = "connections.yaml",
        *,
        config_loader: ConfigLoader | None = None,
        connector_factory: ConnectorFactory | None = None,
        authorizer: ToolAuthorizer | None = None,
        tool_cache_ttl_sec: float = 60.0,
        tool_cache_max_entries: int = 128,
    ) -> None:
        loader = config_loader or YamlConfigLoader(config_path)
        self.config = loader.load()
        self.sources: dict[str, SourceConfig] = {s.id: s for s in self.config.sources}
        self._connector_factory = connector_factory or DefaultConnectorFactory()
        self._authorizer = authorizer or RoleBasedToolAuthorizer()
        self._connectors: dict[str, SourceConnector] = {}
        self._discovered_tools: dict[str, list[dict[str, Any]]] = {}
        self._cached_schemas: dict[str, list[dict[str, Any]]] = {}
        self._degraded_sources: dict[str, str] = {}
        self._tool_cache_ttl_sec = tool_cache_ttl_sec
        self._tool_cache_max_entries = tool_cache_max_entries
        self._tool_cache: OrderedDict[
            tuple[str, tuple[str, ...], str, str], tuple[float, list[dict[str, Any]]]
        ] = OrderedDict()

    async def startup(self) -> None:
        tasks = [self._probe_source(src) for src in self.sources.values()]
        await asyncio.gather(*tasks)

    async def shutdown(self) -> None:
        connectors = list(self._connectors.values())
        self._connectors.clear()
        if connectors:
            await asyncio.gather(
                *(connector.close() for connector in connectors),
                return_exceptions=True,
            )

    async def _probe_source(self, src: SourceConfig) -> None:
        t0 = time.perf_counter()
        logger.info(
            "Probing source '%s' (%s, persistent_session=%s)...",
            src.id,
            src.type,
            src.persistent_session,
        )
        try:
            connector = self._get_or_create_connector(src)
            result = await connector.probe()
            self._discovered_tools[src.id] = result.tools
            if result.cached_schema is not None:
                self._cached_schemas[src.id] = result.cached_schema
            self._degraded_sources.pop(src.id, None)

            elapsed_ms = (time.perf_counter() - t0) * 1000
            logger.info(
                "Source '%s' ready (%d tools discovered, schema_cached=%s) in %.0fms.",
                src.id,
                len(result.tools),
                src.id in self._cached_schemas,
                elapsed_ms,
            )
        except Exception as exc:
            err_msg = str(exc) or repr(exc)
            logger.warning("Source '%s' degraded: %s", src.id, err_msg)
            self._degraded_sources[src.id] = err_msg
            self._discovered_tools[src.id] = []

    def _get_or_create_connector(self, src: SourceConfig) -> SourceConnector:
        connector = self._connectors.get(src.id)
        if connector is None:
            connector = self._connector_factory.create(src)
            self._connectors[src.id] = connector
        return connector

    def get_sources_status(self) -> dict[str, dict[str, Any]]:
        sources_status: dict[str, dict[str, Any]] = {}
        for src_id in self.sources:
            if src_id in self._degraded_sources:
                sources_status[src_id] = {
                    "status": "degraded",
                    "error": self._degraded_sources[src_id],
                }
            elif src_id in self._discovered_tools:
                connector = self._connectors.get(src_id)
                src = self.sources[src_id]
                has_static = bool(src.db_schema and src.db_schema.has_static_schema)
                sources_status[src_id] = {
                    "status": "ready",
                    "tools": len(self._discovered_tools[src_id]),
                    "schema_cached": has_static or (src_id in self._cached_schemas),
                    "persistent_session": bool(
                        connector and connector.is_persistent
                    ),
                }
            else:
                sources_status[src_id] = {"status": "probing"}
        return sources_status

    def get_sources_for_user(self, user: UserContext) -> list[dict[str, Any]]:
        statuses = self.get_sources_status()
        authorized_sources: list[dict[str, Any]] = []
        for src_id, src in self.sources.items():
            if self._authorizer.can_access_source(src, user):
                status_info = statuses.get(src_id, {"status": "probing"})
                authorized_sources.append(
                    {
                        "id": src.id,
                        "name": src.name or src.id,
                        "type": src.type,
                        "status": status_info["status"],
                    }
                )
        return authorized_sources

    def get_tools_for_user(
        self, user: UserContext, source_ids: list[str] | None = None
    ) -> list[dict[str, Any]]:
        allowed_source_ids = set(source_ids) if source_ids is not None else None
        authorized: list[dict[str, Any]] = []
        for src_id, tools in self._discovered_tools.items():
            if allowed_source_ids is not None and src_id not in allowed_source_ids:
                continue
            src = self.sources[src_id]
            hide_discovery = bool(src.db_schema and src.db_schema.has_static_schema)
            for tool in tools:
                if hide_discovery and tool["raw_name"] == "search_objects":
                    continue
                if self._authorizer.can_call_tool(src, tool["raw_name"], user):
                    authorized.append(tool)
        return authorized

    def get_cached_schemas_for_user(
        self, user: UserContext, source_ids: list[str] | None = None
    ) -> dict[str, list[dict[str, Any]]]:
        allowed_source_ids = set(source_ids) if source_ids is not None else None
        schemas: dict[str, list[dict[str, Any]]] = {}
        for src_id, src in self.sources.items():
            if allowed_source_ids is not None and src_id not in allowed_source_ids:
                continue
            if not self._authorizer.can_access_source(src, user):
                continue
            if src.db_schema and src.db_schema.has_static_schema:
                user_schema = build_user_schema_from_db_config(src, user)
                if user_schema:
                    schemas[src_id] = user_schema
            elif src_id in self._cached_schemas:
                allowed_objs = get_user_allowed_object_names(src, user)
                schemas[src_id] = filter_schema_objects(
                    self._cached_schemas[src_id],
                    allowed_objs,
                    strict=has_object_restrictions(src),
                )
        return schemas

    def get_allowed_objects_for_user(
        self, user: UserContext, source_ids: list[str] | None = None
    ) -> dict[str, list[str]]:
        allowed_source_ids = set(source_ids) if source_ids is not None else None
        allowed_by_source: dict[str, list[str]] = {}
        for src_id, src in self.sources.items():
            if allowed_source_ids is not None and src_id not in allowed_source_ids:
                continue
            if has_object_restrictions(src) and self._authorizer.can_access_source(src, user):
                allowed_by_source[src_id] = get_user_allowed_object_names(src, user)
        return allowed_by_source

    async def call_tool(
        self,
        qualified_name: str,
        arguments: dict[str, Any],
        user: UserContext,
    ) -> list[dict[str, Any]]:
        if "__" not in qualified_name:
            raise ValueError(f"Invalid qualified tool name: {qualified_name}")
        source_id, raw_name = qualified_name.split("__", 1)
        src = self.sources.get(source_id)
        if not src:
            raise ValueError(f"Unknown source: {source_id}")
        if not self._authorizer.can_call_tool(src, raw_name, user):
            raise PermissionError(
                f"User {user.user_id} is not authorized for {qualified_name}"
            )

        sql_text = arguments.get("sql") or arguments.get("query")
        if isinstance(sql_text, str) and sql_text.strip():
            validate_sql_for_user(sql_text, src, user)

        cache_key = (
            user.tenant_id,
            tuple(sorted(user.roles)),
            qualified_name,
            json.dumps(arguments, sort_keys=True, default=str),
        )
        now = time.monotonic()
        if self._tool_cache_ttl_sec > 0:
            cached = self._tool_cache.get(cache_key)
            if cached is not None:
                expires_at, cached_rows = cached
                if now < expires_at:
                    self._tool_cache.move_to_end(cache_key)
                    logger.info(
                        "[registry] call_tool=%s cache_hit (%d row(s))",
                        qualified_name,
                        len(cached_rows),
                    )
                    return [dict(r) for r in cached_rows]
                self._tool_cache.pop(cache_key, None)

        t0 = time.perf_counter()
        connector = self._get_or_create_connector(src)
        rows = await connector.call_tool(raw_name, arguments, user)
        if has_object_restrictions(src) and raw_name in ("search_objects", "list_tables"):
            rows = filter_schema_objects(
                rows,
                get_user_allowed_object_names(src, user),
                strict=True,
            )
        elif isinstance(sql_text, str) and sql_text.strip():
            rows = filter_rows_for_user(rows, sql_text, src, user)

        if self._tool_cache_ttl_sec > 0:
            self._tool_cache[cache_key] = (
                time.monotonic() + self._tool_cache_ttl_sec,
                [dict(r) for r in rows],
            )
            self._tool_cache.move_to_end(cache_key)
            while len(self._tool_cache) > self._tool_cache_max_entries:
                self._tool_cache.popitem(last=False)

        logger.info(
            "[registry] call_tool=%s returned %d row(s) in %.0fms (persistent=%s)",
            qualified_name,
            len(rows),
            (time.perf_counter() - t0) * 1000,
            connector.is_persistent,
        )
        return rows
