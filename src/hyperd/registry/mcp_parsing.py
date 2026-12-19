from __future__ import annotations

import json
import logging
from typing import Any

from mcp import ClientSession

from hyperd.registry.models import SourceConfig
from hyperd.registry.object_filter import filter_schema_objects, get_configured_object_names
from hyperd.registry.protocols import McpResponseParser

logger = logging.getLogger(__name__)


class JsonMcpResponseParser:
    """Normalizes MCP CallToolResult payloads into a list of row dicts."""

    def extract_rows(self, mcp_result: Any) -> list[dict[str, Any]]:
        is_error = bool(getattr(mcp_result, "isError", False))
        rows: list[dict[str, Any]] = []
        error_texts: list[str] = []

        for item in getattr(mcp_result, "content", []):
            text = getattr(item, "text", None)
            if not text:
                continue
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                if is_error:
                    error_texts.append(text)
                else:
                    rows.append({"text": text})
                continue

            if isinstance(parsed, dict) and self._is_error_payload(parsed):
                err_msg = str(parsed.get("error") or parsed.get("message") or text)
                code = parsed.get("code")
                error_texts.append(f"{err_msg} (code={code})" if code else err_msg)
                continue

            if is_error:
                error_texts.append(text)
                continue

            if isinstance(parsed, list):
                rows.extend(parsed)
            elif isinstance(parsed, dict):
                rows.extend(self._extract_from_dict(parsed))

        if error_texts:
            raise RuntimeError("; ".join(error_texts))
        if is_error:
            raise RuntimeError("MCP tool returned an error with no details.")
        return rows

    @staticmethod
    def _is_error_payload(payload: dict[str, Any]) -> bool:
        if payload.get("success") is False:
            return True
        if (
            payload.get("error")
            and "rows" not in payload
            and "results" not in payload
            and "data" not in payload
        ):
            return True
        return False

    @classmethod
    def _extract_from_dict(cls, payload: dict[str, Any]) -> list[dict[str, Any]]:
        data = payload.get("data")
        if isinstance(data, dict):
            return cls._extract_records(data)
        if isinstance(data, list):
            return data
        return cls._extract_records(payload)

    @staticmethod
    def _extract_records(mapping: dict[str, Any]) -> list[dict[str, Any]]:
        statements = mapping.get("statements")
        if isinstance(statements, list):
            rows: list[dict[str, Any]] = []
            for stmt in statements:
                if isinstance(stmt, dict) and isinstance(stmt.get("rows"), list):
                    rows.extend(stmt["rows"])
            return rows
        if isinstance(mapping.get("rows"), list):
            return mapping["rows"]
        if isinstance(mapping.get("results"), list):
            return mapping["results"]
        return [mapping]


class SearchObjectsSchemaExtractor:
    """Probes an MCP session's search_objects tool to cache database schemas."""

    _PROBE_ARGUMENTS: tuple[dict[str, Any], ...] = (
        {"object_type": "table", "detail_level": "full"},
        {"object_type": "table"},
        {},
    )

    def __init__(self, response_parser: McpResponseParser | None = None) -> None:
        self._response_parser = response_parser or JsonMcpResponseParser()

    async def extract(
        self,
        session: ClientSession,
        source: SourceConfig,
        discovered_tools: list[dict[str, Any]],
    ) -> list[dict[str, Any]] | None:
        if not source.cache_schema:
            return None
        # Static schema defined in db_config eliminates startup search_objects probe
        if source.db_schema and source.db_schema.has_static_schema:
            logger.info(
                "Source '%s' uses static db_config schema (%d object(s)); skipping search_objects probe",
                source.id,
                len(source.db_schema.objects),
            )
            return None
        raw_names = {t["raw_name"] for t in discovered_tools}
        if "search_objects" not in raw_names:
            return None

        configured_objects = get_configured_object_names(source)
        for args in self._PROBE_ARGUMENTS:
            try:
                res = await session.call_tool("search_objects", args)
                rows = self._response_parser.extract_rows(res)
                if rows:
                    filtered_rows = filter_schema_objects(rows, configured_objects)
                    logger.info(
                        "Source '%s' cached schema (%d/%d object(s)) using args=%s",
                        source.id,
                        len(filtered_rows),
                        len(rows),
                        args,
                    )
                    return filtered_rows
            except Exception as exc:
                logger.debug(
                    "Schema cache attempt for '%s' with %s failed: %s",
                    source.id,
                    args,
                    exc,
                )
        return None
