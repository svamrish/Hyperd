from __future__ import annotations

from typing import Any

from hyperd.auth import UserContext
from hyperd.registry.models import SourceConfig
from hyperd.registry.object_filter import (
    can_user_access_db_object,
    get_effective_db_roles,
)


class RoleBasedToolAuthorizer:
    """Evaluates RBAC access for data sources and individual tools."""

    def can_access_source(self, source: SourceConfig, user: UserContext) -> bool:
        db_roles = get_effective_db_roles(source)
        if db_roles and user.has_any_role(db_roles):
            return True
        if source.db_schema and source.db_schema.objects:
            return any(
                can_user_access_db_object(source, obj, user)
                for obj in source.db_schema.objects
            )
        return False

    def can_call_tool(
        self, source: SourceConfig, raw_tool_name: str, user: UserContext
    ) -> bool:
        if not self.can_access_source(source, user):
            return False
        if raw_tool_name in source.tool_permissions:
            return user.has_any_role(source.tool_permissions[raw_tool_name])
        return True


class AllowBlockToolFilter:
    """Filters discovered MCP tools by allow/block lists and normalizes descriptors."""

    def filter_tools(
        self, source: SourceConfig, raw_tools: list[Any]
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for tool in raw_tools:
            if source.allow_tools is not None and tool.name not in source.allow_tools:
                continue
            if tool.name in source.block_tools:
                continue
            out.append(
                {
                    "source_id": source.id,
                    "name": f"{source.id}__{tool.name}",
                    "raw_name": tool.name,
                    "description": tool.description or "",
                    "input_schema": tool.inputSchema,
                }
            )
        return out
