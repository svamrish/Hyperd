from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from hyperd.auth import UserContext
from hyperd.registry import (
    AllowBlockToolFilter,
    ConnectionsFile,
    DefaultConnectorFactory,
    JsonMcpResponseParser,
    McpSseConnector,
    McpStdioConnector,
    ProbeResult,
    RestSourceConnector,
    RoleBasedToolAuthorizer,
    SearchObjectsSchemaExtractor,
    SourceConfig,
    UnifiedRegistry,
    YamlConfigLoader,
    expand_env_vars,
)


def _make_user(*roles: str, user_id: str = "u1", tenant_id: str = "t1") -> UserContext:
    return UserContext(user_id=user_id, tenant_id=tenant_id, roles=tuple(roles))


class _InMemoryConfigLoader:
    def __init__(self, sources: list[SourceConfig]) -> None:
        self._file = ConnectionsFile(sources=sources)

    def load(self) -> ConnectionsFile:
        return self._file


class _FakeConnector:
    def __init__(
        self,
        *,
        tools: list[dict[str, Any]] | None = None,
        cached_schema: list[dict[str, Any]] | None = None,
        rows: list[dict[str, Any]] | None = None,
        persistent: bool = False,
        fail_probe: Exception | None = None,
    ) -> None:
        self._tools = tools or []
        self._cached_schema = cached_schema
        self._rows = rows or []
        self._persistent = persistent
        self._fail_probe = fail_probe
        self.closed = False
        self.calls: list[tuple[str, dict[str, Any], str]] = []

    @property
    def is_persistent(self) -> bool:
        return self._persistent

    async def probe(self) -> ProbeResult:
        if self._fail_probe is not None:
            raise self._fail_probe
        return ProbeResult(tools=self._tools, cached_schema=self._cached_schema)

    async def call_tool(
        self, raw_name: str, arguments: dict[str, Any], user: UserContext
    ) -> list[dict[str, Any]]:
        self.calls.append((raw_name, arguments, user.user_id))
        return self._rows

    async def close(self) -> None:
        self.closed = True


class _FakeConnectorFactory:
    def __init__(self, mapping: dict[str, _FakeConnector]) -> None:
        self._mapping = mapping

    def create(self, source: SourceConfig) -> _FakeConnector:
        return self._mapping[source.id]


# ---------------------------------------------------------------------------
# Config Loading & Env Expansion
# ---------------------------------------------------------------------------


def test_expand_env_vars_nested_and_missing():
    data = {
        "dsn": "postgres://${USER}:${PASS}@localhost/db",
        "list": ["${USER}", 42],
    }
    expanded = expand_env_vars(data, env={"USER": "alice", "PASS": "secret"})
    assert expanded == {
        "dsn": "postgres://alice:secret@localhost/db",
        "list": ["alice", 42],
    }

    with pytest.raises(ValueError, match="MISSING_VAR"):
        expand_env_vars("${MISSING_VAR}", env={})


def test_yaml_config_loader(tmp_path):
    cfg = tmp_path / "connections.yaml"
    cfg.write_text(
        """
sources:
  - id: analytics
    type: rest
    base_url: "https://api.example.com"
    endpoint: "/${ENV_STAGE}/metrics"
    allowed_roles: ["analyst"]
""",
        encoding="utf-8",
    )
    loaded = YamlConfigLoader(str(cfg), env={"ENV_STAGE": "v1"}).load()
    assert len(loaded.sources) == 1
    assert loaded.sources[0].id == "analytics"
    assert loaded.sources[0].endpoint == "/v1/metrics"


# ---------------------------------------------------------------------------
# Authorization & Tool Filtering
# ---------------------------------------------------------------------------


def test_role_based_tool_authorizer():
    src = SourceConfig(
        id="db",
        type="mcp_stdio",
        allowed_roles=["admin", "viewer"],
        tool_permissions={"execute_sql": ["admin"]},
    )
    auth = RoleBasedToolAuthorizer()

    admin = _make_user("admin")
    viewer = _make_user("viewer")
    guest = _make_user("guest")

    assert auth.can_access_source(src, admin) is True
    assert auth.can_access_source(src, viewer) is True
    assert auth.can_access_source(src, guest) is False

    assert auth.can_call_tool(src, "execute_sql", admin) is True
    assert auth.can_call_tool(src, "execute_sql", viewer) is False
    assert auth.can_call_tool(src, "search_objects", viewer) is True
    assert auth.can_call_tool(src, "search_objects", guest) is False


def test_allow_block_tool_filter():
    src = SourceConfig(
        id="db",
        type="mcp_stdio",
        allow_tools=["search_objects", "execute_sql", "drop_table"],
        block_tools=["drop_table"],
    )
    raw = [
        SimpleNamespace(name="search_objects", description="Search", inputSchema={"type": "object"}),
        SimpleNamespace(name="execute_sql", description=None, inputSchema={}),
        SimpleNamespace(name="drop_table", description="Danger", inputSchema={}),
        SimpleNamespace(name="unlisted", description="Nope", inputSchema={}),
    ]
    filtered = AllowBlockToolFilter().filter_tools(src, raw)
    assert [t["name"] for t in filtered] == ["db__search_objects", "db__execute_sql"]
    assert filtered[1]["description"] == ""


# ---------------------------------------------------------------------------
# MCP Response Parsing & Schema Extraction
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (json.dumps([{"a": 1}]), [{"a": 1}]),
        (json.dumps({"data": [{"a": 2}]}), [{"a": 2}]),
        (json.dumps({"data": {"rows": [{"a": 3}]}}), [{"a": 3}]),
        (json.dumps({"data": {"results": [{"a": 4}]}}), [{"a": 4}]),
        (
            json.dumps({"data": {"statements": [{"rows": [{"a": 5}]}, {"rows": [{"a": 6}]}]}}),
            [{"a": 5}, {"a": 6}],
        ),
        (json.dumps({"statements": [{"rows": [{"a": 7}]}]}), [{"a": 7}]),
        (json.dumps({"rows": [{"a": 8}]}), [{"a": 8}]),
        (json.dumps({"results": [{"a": 9}]}), [{"a": 9}]),
        (json.dumps({"x": 10}), [{"x": 10}]),
        ("plain text", [{"text": "plain text"}]),
    ],
)
def test_json_mcp_response_parser(text: str, expected: list[dict[str, Any]]):
    mcp_result = SimpleNamespace(content=[SimpleNamespace(text=text)])
    assert JsonMcpResponseParser().extract_rows(mcp_result) == expected


@pytest.mark.asyncio
async def test_search_objects_schema_extractor_fallback():
    calls: list[dict[str, Any]] = []

    class _FakeSession:
        async def call_tool(self, name: str, args: dict[str, Any]):
            calls.append(args)
            if "detail_level" in args:
                raise RuntimeError("unsupported arg")
            return SimpleNamespace(
                content=[SimpleNamespace(text=json.dumps({"rows": [{"table": "orders"}]}))]
            )

    src = SourceConfig(id="db", type="mcp_stdio", cache_schema=True)
    tools = [{"raw_name": "search_objects"}]
    rows = await SearchObjectsSchemaExtractor().extract(_FakeSession(), src, tools)
    assert rows == [{"table": "orders"}]
    assert len(calls) == 2


# ---------------------------------------------------------------------------
# Connectors & Factory (OCP / LSP)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rest_source_connector_probe_and_call():
    def _handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-Tenant-ID"] == "t1"
        assert request.headers["X-User-ID"] == "u1"
        assert request.url.params["limit"] == "5"
        return httpx.Response(200, json={"data": [{"id": 1}, {"id": 2}]})

    client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    src = SourceConfig(
        id="sales_api",
        type="rest",
        base_url="https://api.test",
        endpoint="/orders",
        method="GET",
        allowed_roles=["analyst"],
    )
    connector = RestSourceConnector(src, http_client=client)
    try:
        probe = await connector.probe()
        assert len(probe.tools) == 1
        assert probe.tools[0]["name"] == "sales_api__fetch"
        assert connector.is_persistent is False

        rows = await connector.call_tool("fetch", {"params": {"limit": "5"}}, _make_user("analyst"))
        assert rows == [{"id": 1}, {"id": 2}]
    finally:
        await client.aclose()


def test_default_connector_factory_builtin_and_custom_registration():
    factory = DefaultConnectorFactory()
    assert isinstance(
        factory.create(SourceConfig(id="r", type="rest")), RestSourceConnector
    )
    assert isinstance(
        factory.create(SourceConfig(id="s", type="mcp_http")), McpSseConnector
    )
    assert isinstance(
        factory.create(SourceConfig(id="d", type="dbhub")), McpSseConnector
    )
    assert isinstance(
        factory.create(SourceConfig(id="p", type="mcp_stdio")), McpStdioConnector
    )

    with pytest.raises(ValueError, match="Unsupported source type"):
        factory.create(SourceConfig(id="x", type="graphql"))

    custom_connector = _FakeConnector()
    factory.register("graphql", lambda _src: custom_connector)
    assert factory.create(SourceConfig(id="x", type="graphql")) is custom_connector


# ---------------------------------------------------------------------------
# UnifiedRegistry Orchestration (DIP)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_unified_registry_lifecycle_rbac_and_status():
    ok_src = SourceConfig(
        id="warehouse",
        type="mcp_stdio",
        allowed_roles=["admin", "viewer"],
        tool_permissions={"execute_sql": ["admin"]},
    )
    bad_src = SourceConfig(
        id="broken",
        type="mcp_http",
        allowed_roles=["admin"],
    )

    ok_connector = _FakeConnector(
        tools=[
            {"source_id": "warehouse", "name": "warehouse__search_objects", "raw_name": "search_objects"},
            {"source_id": "warehouse", "name": "warehouse__execute_sql", "raw_name": "execute_sql"},
        ],
        cached_schema=[{"table": "movies"}],
        rows=[{"count": 42}],
        persistent=True,
    )
    bad_connector = _FakeConnector(fail_probe=RuntimeError("connection refused"))

    registry = UnifiedRegistry(
        config_loader=_InMemoryConfigLoader([ok_src, bad_src]),
        connector_factory=_FakeConnectorFactory({"warehouse": ok_connector, "broken": bad_connector}),
    )

    # Before startup: both probing
    assert registry.get_sources_status() == {
        "warehouse": {"status": "probing"},
        "broken": {"status": "probing"},
    }

    await registry.startup()

    status = registry.get_sources_status()
    assert status["warehouse"] == {
        "status": "ready",
        "tools": 2,
        "schema_cached": True,
        "persistent_session": True,
    }
    assert status["broken"] == {
        "status": "degraded",
        "error": "connection refused",
    }

    admin = _make_user("admin")
    viewer = _make_user("viewer")
    guest = _make_user("guest")

    assert [t["name"] for t in registry.get_tools_for_user(admin)] == [
        "warehouse__search_objects",
        "warehouse__execute_sql",
    ]
    assert [t["name"] for t in registry.get_tools_for_user(viewer)] == [
        "warehouse__search_objects",
    ]
    assert registry.get_tools_for_user(guest) == []

    assert registry.get_cached_schemas_for_user(viewer) == {"warehouse": [{"table": "movies"}]}
    assert registry.get_cached_schemas_for_user(guest) == {}

    assert registry.get_sources_for_user(admin) == [
        {"id": "warehouse", "name": "warehouse", "type": "mcp_stdio", "status": "ready"},
        {"id": "broken", "name": "broken", "type": "mcp_http", "status": "degraded"},
    ]
    assert registry.get_sources_for_user(viewer) == [
        {"id": "warehouse", "name": "warehouse", "type": "mcp_stdio", "status": "ready"},
    ]
    assert registry.get_sources_for_user(guest) == []

    assert [t["name"] for t in registry.get_tools_for_user(admin, source_ids=["warehouse"])] == [
        "warehouse__search_objects",
        "warehouse__execute_sql",
    ]
    assert registry.get_tools_for_user(admin, source_ids=["broken"]) == []
    assert registry.get_cached_schemas_for_user(admin, source_ids=["broken"]) == {}

    rows = await registry.call_tool("warehouse__execute_sql", {"sql": "SELECT 1"}, admin)
    assert rows == [{"count": 42}]
    assert ok_connector.calls == [("execute_sql", {"sql": "SELECT 1"}, "u1")]

    # Second identical call for same tenant & roles hits TTL cache (no new connector call)
    cached_rows = await registry.call_tool("warehouse__execute_sql", {"sql": "SELECT 1"}, admin)
    assert cached_rows == [{"count": 42}]
    assert len(ok_connector.calls) == 1

    # Different tenant bypasses cache
    other_tenant_admin = _make_user("admin", user_id="u2", tenant_id="t2")
    await registry.call_tool("warehouse__execute_sql", {"sql": "SELECT 1"}, other_tenant_admin)
    assert len(ok_connector.calls) == 2

    with pytest.raises(PermissionError):
        await registry.call_tool("warehouse__execute_sql", {"sql": "SELECT 1"}, viewer)

    with pytest.raises(ValueError, match="Unknown source"):
        await registry.call_tool("missing__execute_sql", {}, admin)

    with pytest.raises(ValueError, match="Invalid qualified tool name"):
        await registry.call_tool("malformed_name", {}, admin)

    await registry.shutdown()
    assert ok_connector.closed is True
    assert bad_connector.closed is True


@pytest.mark.asyncio
async def test_allowed_objects_restricts_schema_discovery_and_sql() -> None:
    src = SourceConfig(
        id="ott",
        type="mcp_stdio",
        allowed_roles=["admin"],
        allowed_objects=["public.movies", "shows"],
        allow_tools=["search_objects", "execute_sql"],
        tool_permissions={"search_objects": ["admin"], "execute_sql": ["admin"]},
    )
    connector = _FakeConnector(
        tools=[
            {"source_id": "ott", "name": "ott__search_objects", "raw_name": "search_objects"},
            {"source_id": "ott", "name": "ott__execute_sql", "raw_name": "execute_sql"},
        ],
        cached_schema=[
            {"schema": "public", "name": "movies", "columns": ["id", "title"]},
            {"schema": "public", "name": "shows", "columns": ["id", "title"]},
            {"schema": "public", "name": "users_pii", "columns": ["id", "email"]},
        ],
        rows=[
            {"schema": "public", "name": "movies"},
            {"schema": "public", "name": "users_pii"},
        ],
    )
    registry = UnifiedRegistry(
        config_loader=_InMemoryConfigLoader([src]),
        connector_factory=_FakeConnectorFactory({"ott": connector}),
        tool_cache_ttl_sec=0.0,
    )
    await registry.startup()
    admin = _make_user("admin")

    # Cached schema is filtered to only allowed objects
    cached = registry.get_cached_schemas_for_user(admin)
    assert [row["name"] for row in cached["ott"]] == ["movies", "shows"]
    assert registry.get_allowed_objects_for_user(admin) == {"ott": ["public.movies", "shows"]}

    # Direct search_objects call results are also filtered
    discovered = await registry.call_tool("ott__search_objects", {"object_type": "table"}, admin)
    assert [row["name"] for row in discovered] == ["movies"]

    # Allowed SQL queries (including CTEs, schema-qualified, and JOINs of allowed tables) succeed
    await registry.call_tool(
        "ott__execute_sql",
        {
            "sql": (
                "WITH recent AS (SELECT id FROM public.movies) "
                "SELECT r.id FROM recent r JOIN shows s ON r.id = s.id"
            )
        },
        admin,
    )

    # Query referencing a disallowed table is blocked before reaching the connector
    with pytest.raises(PermissionError, match="users_pii"):
        await registry.call_tool(
            "ott__execute_sql",
            {"sql": "SELECT * FROM public.users_pii LIMIT 10"},
            admin,
        )

    await registry.shutdown()


@pytest.mark.asyncio
async def test_empty_allowed_objects_preserves_normal_flow() -> None:
    src = SourceConfig(
        id="ott",
        type="mcp_stdio",
        allowed_roles=["admin"],
        allowed_objects=[],
        allow_tools=["search_objects", "execute_sql"],
        tool_permissions={"search_objects": ["admin"], "execute_sql": ["admin"]},
    )
    connector = _FakeConnector(
        tools=[
            {"source_id": "ott", "name": "ott__search_objects", "raw_name": "search_objects"},
            {"source_id": "ott", "name": "ott__execute_sql", "raw_name": "execute_sql"},
        ],
        cached_schema=[
            {"schema": "public", "name": "movies"},
            {"schema": "public", "name": "users_pii"},
        ],
        rows=[{"count": 10}],
    )
    registry = UnifiedRegistry(
        config_loader=_InMemoryConfigLoader([src]),
        connector_factory=_FakeConnectorFactory({"ott": connector}),
    )
    await registry.startup()
    admin = _make_user("admin")

    assert len(registry.get_cached_schemas_for_user(admin)["ott"]) == 2
    assert registry.get_allowed_objects_for_user(admin) == {}
    rows = await registry.call_tool(
        "ott__execute_sql", {"sql": "SELECT * FROM public.users_pii"}, admin
    )
    assert rows == [{"count": 10}]
    await registry.shutdown()


@pytest.mark.asyncio
async def test_db_config_yaml_hierarchical_rbac_and_eliminates_search_objects(
    tmp_path,
) -> None:
    db_dir = tmp_path / "db_configs"
    db_dir.mkdir()
    db_file = db_dir / "ott_db.yaml"
    db_file.write_text(
        """
type: mcp_stdio
command: npx
args: ["-y", "@bytebase/dbhub"]
timeout_sec: 30
persistent_session: true
database: knowhere
default_schema: public
allowed_roles: ["admin", "finance_analyst", "viewer"]
allow_tools: ["search_objects", "execute_sql"]
tool_permissions:
  search_objects: ["admin", "finance_analyst", "viewer"]
  execute_sql: ["admin", "finance_analyst", "viewer"]
objects:
  - name: movies
    schema: public
    type: table
    columns:
      - name: id
        type: integer
      - name: title
        type: text
      - name: revenue
        type: numeric
        allowed_roles: ["admin", "finance_analyst"]
  - name: internal_audit
    schema: public
    type: table
    allowed_roles: ["admin"]
    columns:
      - name: event_id
        type: integer
      - name: actor
        type: text
""",
        encoding="utf-8",
    )
    conn_file = tmp_path / "connections.yaml"
    conn_file.write_text(
        """
sources:
  - id: ott
    name: OTT
    db_config: db_configs/ott_db.yaml
""",
        encoding="utf-8",
    )

    connector = _FakeConnector(
        tools=[
            {"source_id": "ott", "name": "ott__search_objects", "raw_name": "search_objects"},
            {"source_id": "ott", "name": "ott__execute_sql", "raw_name": "execute_sql"},
        ],
        rows=[{"id": 1, "title": "Inception", "revenue": 830}],
    )
    registry = UnifiedRegistry(
        config_path=str(conn_file),
        connector_factory=_FakeConnectorFactory({"ott": connector}),
        tool_cache_ttl_sec=0.0,
    )
    await registry.startup()

    admin = _make_user("admin")
    analyst = _make_user("finance_analyst", user_id="u2")
    viewer = _make_user("viewer", user_id="u3")
    guest = _make_user("guest", user_id="u4")

    # Static db_config schema eliminates search_objects from tools exposed to LLM
    assert [t["name"] for t in registry.get_tools_for_user(viewer)] == ["ott__execute_sql"]
    assert [t["name"] for t in registry.get_tools_for_user(admin)] == ["ott__execute_sql"]
    assert registry.get_tools_for_user(guest) == []

    # Per-user schema projection respects DB -> object -> column RBAC
    viewer_schema = registry.get_cached_schemas_for_user(viewer)["ott"]
    assert [o["name"] for o in viewer_schema] == ["movies"]
    assert [c["name"] for c in viewer_schema[0]["columns"]] == ["id", "title"]

    analyst_schema = registry.get_cached_schemas_for_user(analyst)["ott"]
    assert [o["name"] for o in analyst_schema] == ["movies"]
    assert [c["name"] for c in analyst_schema[0]["columns"]] == ["id", "title", "revenue"]

    admin_schema = registry.get_cached_schemas_for_user(admin)["ott"]
    assert [o["name"] for o in admin_schema] == ["movies", "internal_audit"]

    # Viewer can query permitted columns, and defense-in-depth strips restricted columns from rows
    rows = await registry.call_tool(
        "ott__execute_sql", {"sql": "SELECT id, title FROM public.movies"}, viewer
    )
    assert rows == [{"id": 1, "title": "Inception"}]

    # Viewer cannot SELECT * when restricted columns exist on movies
    with pytest.raises(PermissionError, match="SELECT \\*"):
        await registry.call_tool(
            "ott__execute_sql", {"sql": "SELECT * FROM public.movies"}, viewer
        )

    # Viewer cannot query restricted column `revenue`
    with pytest.raises(PermissionError, match="revenue"):
        await registry.call_tool(
            "ott__execute_sql", {"sql": "SELECT title, revenue FROM movies"}, viewer
        )

    # Viewer cannot query admin-only object `internal_audit`
    with pytest.raises(PermissionError, match="internal_audit"):
        await registry.call_tool(
            "ott__execute_sql", {"sql": "SELECT event_id FROM internal_audit"}, viewer
        )

    # Analyst can query `revenue` on `movies`, but not `internal_audit`
    analyst_rows = await registry.call_tool(
        "ott__execute_sql", {"sql": "SELECT title, revenue FROM movies"}, analyst
    )
    assert analyst_rows == [{"id": 1, "title": "Inception", "revenue": 830}]
    with pytest.raises(PermissionError, match="internal_audit"):
        await registry.call_tool(
            "ott__execute_sql", {"sql": "SELECT event_id FROM internal_audit"}, analyst
        )

    # Admin can query `internal_audit`
    await registry.call_tool(
        "ott__execute_sql", {"sql": "SELECT * FROM internal_audit"}, admin
    )

    await registry.shutdown()


def test_mcp_response_parser_raises_on_error_payloads() -> None:
    parser = JsonMcpResponseParser()

    err_json = SimpleNamespace(
        isError=False,
        content=[
            SimpleNamespace(
                text='{"success": false, "error": "operator does not exist: text >= integer", "code": "42883"}'
            )
        ],
    )
    with pytest.raises(RuntimeError, match="operator does not exist: text >= integer"):
        parser.extract_rows(err_json)

    err_flag = SimpleNamespace(
        isError=True,
        content=[SimpleNamespace(text="relation does not exist")],
    )
    with pytest.raises(RuntimeError, match="relation does not exist"):
        parser.extract_rows(err_flag)


def test_extract_sql_referenced_objects_ignores_from_inside_expressions() -> None:
    from hyperd.registry.object_filter import (
        extract_sql_referenced_objects,
        validate_sql_allowed_objects,
    )

    queries = [
        "SELECT EXTRACT(YEAR FROM CURRENT_DATE) AS yr, COUNT(*) FROM public.vw_ott",
        "SELECT EXTRACT(MONTH FROM release_date) AS m FROM public.vw_ott",
        "SELECT TRIM(BOTH ' ' FROM title), SUBSTRING(title FROM 1 FOR 5) FROM public.vw_ott",
        "SELECT title FROM public.vw_ott WHERE genre IS DISTINCT FROM 'Unknown'",
        "SELECT gs FROM public.vw_ott, generate_series(1, 5) AS gs",
    ]
    for sql in queries:
        assert extract_sql_referenced_objects(sql) == ["public.vw_ott"]
        validate_sql_allowed_objects(sql, ["public.vw_ott"], "knowhere_dbhub")

    # Comma joins and EXPLAIN statements must still catch disallowed objects
    with pytest.raises(PermissionError, match="secret_table"):
        validate_sql_allowed_objects(
            "SELECT * FROM public.vw_ott, public.secret_table",
            ["public.vw_ott"],
            "knowhere_dbhub",
        )
    with pytest.raises(PermissionError, match="secret_table"):
        validate_sql_allowed_objects(
            "EXPLAIN SELECT EXTRACT(YEAR FROM CURRENT_DATE) FROM public.secret_table",
            ["public.vw_ott"],
            "knowhere_dbhub",
        )
