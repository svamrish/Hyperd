# Hyper

Reusable, framework-agnostic Python data governance library extracted from **Graphica**.

Hyper provides three cohesive building blocks:

- **`hyper.auth`** — Immutable `UserContext`, role/claim helpers, and configurable `JwtAuthenticator` (`decode_jwt_token`). Optional FastAPI integration lives in `hyper.auth.fastapi`.
- **`hyper.registry`** — `UnifiedRegistry` for MCP (`stdio` & `sse`) and REST sources with YAML configuration loading (`${VAR}` expansion and `db_config` merging), hierarchical RBAC (`database -> object -> column`), static schema projection, `sqlglot` AST + regex SQL guardrails, defense-in-depth row column filtering, and TTL result caching.
- **`hyper.sandbox`** — Per-request in-memory `DuckDBSandbox` (`enable_external_access=False`) with parameterized row-level security (`TablePolicy.row_filter_column` / `row_filter_claim`), role-based column redaction, `sqlglot` SQL AST hardening & view rewriting, zero-copy PyArrow ingestion/output, and timed query interruption.

## Installation

Core library (no FastAPI dependency):

```bash
uv add hyper
```

With optional FastAPI JWT dependency:

```bash
uv add "hyper[fastapi]"
```

For local editable consumption in a sibling `uv` workspace:

```toml
# Workspace root pyproject.toml
[tool.uv.sources]
hyper = { path = "../Hyper", editable = true }
```

## Quick Start

### Identity & Optional FastAPI Dependency

```python
from hyper.auth import JwtAuthenticator, UserContext

auth = JwtAuthenticator(secret="your-secret")
user: UserContext = auth.decode(bearer_token)

# Optional FastAPI integration (requires hyper[fastapi])
from fastapi import Depends, FastAPI
from hyper.auth.fastapi import get_current_user

app = FastAPI()

@app.get("/me")
def me(user: UserContext = Depends(get_current_user)):
    return user.model_dump()
```

### Governed Data Registry

```python
from hyper.registry import UnifiedRegistry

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
