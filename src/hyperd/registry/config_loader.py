from __future__ import annotations

from collections.abc import Mapping
import os
from pathlib import Path
import re
from typing import Any

import yaml

from hyperd.registry.models import ConnectionsFile, DbConfig

_ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def expand_env_vars(value: Any, env: Mapping[str, str] | None = None) -> Any:
    lookup = os.environ if env is None else env

    if isinstance(value, str):

        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            env_val = lookup.get(var_name)
            if env_val is None:
                raise ValueError(
                    f"Missing required environment variable referenced in config: {var_name}"
                )
            return env_val

        return _ENV_VAR_PATTERN.sub(_replace, value)
    if isinstance(value, list):
        return [expand_env_vars(item, lookup) for item in value]
    if isinstance(value, dict):
        return {k: expand_env_vars(v, lookup) for k, v in value.items()}
    return value


_DB_CONNECTION_FIELDS = (
    "name",
    "type",
    "url",
    "base_url",
    "endpoint",
    "method",
    "command",
    "args",
    "timeout_sec",
    "persistent_session",
    "cache_schema",
    "allowed_roles",
    "allowed_objects",
    "allow_tools",
    "block_tools",
    "tool_permissions",
    "policies",
)

_DB_SCHEMA_FIELDS = ("database", "default_schema", "allowed_roles", "objects")


class YamlConfigLoader:
    """Loads and validates a ConnectionsFile from YAML with ${VAR} expansion."""

    def __init__(
        self,
        config_path: str = "connections.yaml",
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._config_path = config_path
        self._env = env

    def load(self) -> ConnectionsFile:
        base_dir = Path(self._config_path).resolve().parent
        with open(self._config_path, "r", encoding="utf-8") as f:
            raw = expand_env_vars(yaml.safe_load(f), self._env)

        if isinstance(raw, dict) and isinstance(raw.get("sources"), list):
            merged_sources: list[Any] = []
            for entry in raw["sources"]:
                if isinstance(entry, dict) and entry.get("db_config"):
                    merged_sources.append(self._merge_db_config(entry, base_dir))
                else:
                    merged_sources.append(entry)
            raw = {**raw, "sources": merged_sources}

        return ConnectionsFile(**raw)

    def _merge_db_config(
        self, entry: dict[str, Any], base_dir: Path
    ) -> dict[str, Any]:
        db_path = Path(str(entry["db_config"]))
        if not db_path.is_absolute():
            db_path = base_dir / db_path
        with open(db_path, "r", encoding="utf-8") as dbf:
            db_raw = expand_env_vars(yaml.safe_load(dbf) or {}, self._env)
        if not isinstance(db_raw, dict):
            raise ValueError(f"DB config at {db_path} must be a YAML mapping.")

        merged = dict(entry)
        for field_name in _DB_CONNECTION_FIELDS:
            if field_name not in merged and field_name in db_raw:
                merged[field_name] = db_raw[field_name]

        if "db_schema" not in merged:
            schema_payload = {
                k: db_raw[k] for k in _DB_SCHEMA_FIELDS if k in db_raw
            }
            merged["db_schema"] = DbConfig(**schema_payload)

        return merged
