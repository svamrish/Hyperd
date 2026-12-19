# Hyper
# hyperd

**Hyper** is designed to serve as a **single, governed Model Context Protocol (MCP) endpoint** unifying heterogeneous enterprise data sources—relational databases, REST/HTTP APIs, network file shares, local filesystems, and lakehouse tables—behind one policy-enforced interface.
**hyperd** is designed to serve as a **single, governed Model Context Protocol (MCP) endpoint** unifying heterogeneous enterprise data sources—relational databases, REST/HTTP APIs, network file shares, local filesystems, and lakehouse tables—behind one policy-enforced interface.

Built as a reusable, framework-agnostic Python data governance library, Hyper provides consistent identity, role-based access control (RBAC), SQL guardrails, and isolated row/column-level security across every connected source.
Built as a reusable, framework-agnostic Python data governance library, hyperd provides consistent identity, role-based access control (RBAC), SQL guardrails, and isolated row/column-level security across every connected source.

## Data Sources

| Source Type | Connectors / Scope | Status |
| :--- | :--- | :--- |
| **Relational Databases** | `mcp_stdio`, `mcp_http`/`sse`, `dbhub` (e.g., PostgreSQL, MySQL, SQL Server via MCP) | Supported |
| **REST / HTTP APIs** | `rest` connector with RBAC and response scoping | Supported |
| **Upstream MCP Servers** | `mcp_stdio` & `mcp_http`/`sse` federation under unified RBAC and SQL guardrails | Supported |
| **Local Filesystems & Network File Shares** | Local directories and SMB/NFS/cloud shares with strict path confinement and RBAC | Planned |
| **Parquet & Open Table Formats** | Apache Parquet, Apache Iceberg, and Delta Lake ([plan](docs/plans/parquet-and-opentable.md)) | Planned |

## Core Building Blocks

Hyper provides three cohesive building blocks:
hyperd provides three cohesive building blocks:

- **`hyper.auth`** — Immutable `UserContext`, role/claim helpers, and configurable `JwtAuthenticator` (`decode_jwt_token`). Optional FastAPI integration lives in `hyper.auth.fastapi`.
- **`hyper.registry`** — `UnifiedRegistry` for MCP (`stdio` & `sse`) and REST sources with YAML configuration loading (`${VAR}` expansion and `db_config` merging), hierarchical RBAC (`database -> object -> column`), static schema projection, `sqlglot` AST + regex SQL guardrails, defense-in-depth row column filtering, and TTL result caching.
- **`hyper.sandbox`** — Per-request in-memory `DuckDBSandbox` (`enable_external_access=False`) with parameterized row-level security (`TablePolicy.row_filter_column` / `row_filter_claim`), role-based column redaction, `sqlglot` SQL AST hardening & view rewriting, zero-copy PyArrow ingestion/output, and timed query interruption.
- **`hyperd.auth`** — Immutable `UserContext`, role/claim helpers, and configurable `JwtAuthenticator` (`decode_jwt_token`). Optional FastAPI integration lives in `hyperd.auth.fastapi`.
- **`hyperd.registry`** — `UnifiedRegistry` for MCP (`stdio` & `sse`) and REST sources with YAML configuration loading (`${VAR}` expansion and `db_config` merging), hierarchical RBAC (`database -> object -> column`), static schema projection, `sqlglot` AST + regex SQL guardrails, defense-in-depth row column filtering, and TTL result caching.
- **`hyperd.sandbox`** — Per-request in-memory `DuckDBSandbox` (`enable_external_access=False`) with parameterized row-level security (`TablePolicy.row_filter_column` / `row_filter_claim`), role-based column redaction, `sqlglot` SQL AST hardening & view rewriting, zero-copy PyArrow ingestion/output, and timed query interruption.

## Installation

Core library (no FastAPI dependency):

```bash
uv add hyper
uv add hyperd
```

With optional FastAPI JWT dependency:

```bash
uv add "hyper[fastapi]"
uv add "hyperd[fastapi]"
```

For local editable consumption in a sibling `uv` workspace:

```toml
# Workspace root pyproject.toml
[tool.uv.sources]
hyper = { path = "../Hyper", editable = true }
hyperd = { path = "../hyperd", editable = true }
```

## Quick Start

### Identity & Optional FastAPI Dependency

```python
from hyper.auth import JwtAuthenticator, UserContext
from hyperd.auth import JwtAuthenticator, UserContext

auth = JwtAuthenticator(secret="your-secret")
user: UserContext = auth.decode(bearer_token)

# Optional FastAPI integration (requires hyper[fastapi])
# Optional FastAPI integration (requires hyperd[fastapi])
from fastapi import Depends, FastAPI
from hyper.auth.fastapi import get_current_user
from hyperd.auth.fastapi import get_current_user

app = FastAPI()

@app.get("/me")
def me(user: UserContext = Depends(get_current_user)):
    return user.model_dump()
```

### Governed Data Registry

```python
from hyper.registry import UnifiedRegistry
from hyperd.registry import UnifiedRegistry

registry = UnifiedRegistry("examples/connections.yaml")
await registry.startup()

tools = registry.get_tools_for_user(user)
schemas = registry.get_cached_schemas_for_user(user)
rows = await registry.call_tool("analytics_db__execute_sql", {"sql": "SELECT order_id, region FROM public.sales_summary"}, user)

await registry.shutdown()
```

### DuckDB Row/Column Security Sandbox

```python
from hyper.registry import TablePolicy
from hyper.sandbox import DuckDBSandbox, SandboxConfig
from hyperd.registry import TablePolicy
from hyperd.sandbox import DuckDBSandbox, SandboxConfig

policy = TablePolicy(
    row_filter_column="tenant_id",
    row_filter_claim="tenant_id",
    masked_columns={"viewer": ["margin"]},
)

with DuckDBSandbox(user, config=SandboxConfig(query_timeout_sec=5.0)) as sandbox:
    sandbox.load_and_scope_dataset("sales", rows, policy=policy)
    result = sandbox.execute_timed_query("SELECT region, margin FROM sales")
```

## Development

```bash
uv sync --group dev
uv run pytest tests
```

See [`examples/connections.yaml`](examples/connections.yaml) and [`examples/db_configs/example_db.yaml`](examples/db_configs/example_db.yaml) for full configuration syntax.

## Roadmap

- [Rust + DataFusion Architecture & Rewrite Plan](docs/plans/rust-datafusion-architecture.md) — Planned pure-Rust rewrite of Hyper as a single-binary MCP gateway (`rmcp`, Streamable HTTP + `stdio`) powered by Apache DataFusion, unifying relational databases, APIs, file shares, filesystems, and Parquet/Iceberg/Delta lakehouse tables.
- [Rust + DataFusion Architecture & Rewrite Plan](docs/plans/rust-datafusion-architecture.md) — Planned pure-Rust rewrite of hyperd as a single-binary MCP gateway (`rmcp`, Streamable HTTP + `stdio`) powered by Apache DataFusion, unifying relational databases, APIs, file shares, filesystems, and Parquet/Iceberg/Delta lakehouse tables.
- **Single MCP Server Endpoint** — Standalone MCP server façade (`stdio`, `SSE`, and Streamable HTTP) exposing `UnifiedRegistry` as one governed endpoint with per-request JWT authentication and role-scoped tool/schema discovery.
- **Filesystem & Network File Share Connectors** — Governed connectors for local filesystems and network shares (SMB/NFS/cloud shares) with root-prefix confinement, schema/file discovery, and RBAC/RLS enforcement.
- [Parquet & Open Table Format Support Plan](docs/plans/parquet-and-opentable.md) — Planned support for governed Apache Parquet, Apache Iceberg, and Delta Lake connectors with pushdown scanning, snapshot-aware caching, and RBAC/RLS enforcement (folded into the Rust + DataFusion plan above).
