from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class TablePolicy(BaseModel):
    row_filter_column: str | None = None
    row_filter_claim: str | None = None
    masked_columns: dict[str, list[str]] = Field(default_factory=dict)


class ColumnConfig(BaseModel):
    name: str
    type: str = "text"
    description: str | None = None
    allowed_roles: list[str] | None = None


class DbObjectConfig(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str
    schema_name: str | None = Field(default=None, alias="schema")
    type: str = "table"
    description: str | None = None
    allowed_roles: list[str] | None = None
    columns: list[ColumnConfig] = Field(default_factory=list)


class DbConfig(BaseModel):
    database: str | None = None
    default_schema: str | None = None
    allowed_roles: list[str] = Field(default_factory=list)
    objects: list[DbObjectConfig] = Field(default_factory=list)

    @property
    def has_static_schema(self) -> bool:
        return bool(self.objects) and all(bool(obj.columns) for obj in self.objects)


class SourceConfig(BaseModel):
    id: str
    name: str | None = None
    type: str
    url: str | None = None
    base_url: str | None = None
    endpoint: str | None = None
    method: str = "GET"
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    timeout_sec: float = 10.0
    persistent_session: bool = False
    cache_schema: bool = True
    db_config: str | None = None
    db_schema: DbConfig | None = None
    allowed_roles: list[str] = Field(default_factory=list)
    allowed_objects: list[str] = Field(default_factory=list)
    allow_tools: list[str] | None = None
    block_tools: list[str] = Field(default_factory=list)
    tool_permissions: dict[str, list[str]] = Field(default_factory=dict)
    policies: dict[str, TablePolicy] = Field(default_factory=dict)


class ConnectionsFile(BaseModel):
    sources: list[SourceConfig]


@dataclass(frozen=True)
class ProbeResult:
    tools: list[dict[str, Any]] = field(default_factory=list)
    cached_schema: list[dict[str, Any]] | None = None
