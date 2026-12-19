# Parquet & Open Table Format Support Plan

> **Status:** Planned (not yet implemented)  
> **Scope:** `hyperd.storage`, `hyperd.registry`, and `hyperd.sandbox`  
> **Superseded by:** [`rust-datafusion-architecture.md`](rust-datafusion-architecture.md) — hyperd is transitioning to a pure-Rust + Apache DataFusion architecture that incorporates and supersedes this Python-era plan.

## 1. Goals

Extend **hyperd** to natively discover, govern, and query:

- **Apache Parquet** datasets — single files, directories, globs, Hive-style partitioned layouts, and cloud object storage (`s3://`, `gs://`, `az://`).
- **Open Table Formats** — **Apache Iceberg** and **Delta Lake** first, with a pluggable abstraction that can later accommodate formats such as Apache Hudi or Apache Paimon.

All new sources must run under the same governance guarantees already provided for MCP and REST sources:

- Hierarchical RBAC (`database -> object -> column`).
- Parameterized row-level security (`TablePolicy.row_filter_column` / `row_filter_claim`).
- Role-based column redaction (`TablePolicy.masked_columns`).
- Zero-trust, read-only SQL execution inside `DuckDBSandbox` with timeouts and memory limits.
- YAML configuration with `${VAR}` credential expansion and `db_config` merging.

---

## 2. Current Baseline in hyperd

hyperd already contains several foundational building blocks that this plan builds on directly:

- **Core dependencies** ([`pyproject.toml`](../../pyproject.toml)): `duckdb>=1.2`, `pyarrow>=18`, `sqlglot>=26`, `pydantic>=2.10,<3`, and `pyyaml>=6.0,<7` are already installed.
- **Isolated execution sandbox** ([`src/hyperd/sandbox/duckdb.py`](../../src/hyperd/sandbox/duckdb.py)):
  - `DuckDBSandbox` enforces `enable_external_access=False`, thread/memory limits, and timed query interruption (`SandboxConfig`).
  - `rewrite_and_validate_sql` blocks DDL/DML nodes (`Command`, `Copy`, `Attach`, `Drop`, `Insert`, `Update`, `Delete`), AST table functions (`ReadCSV`, `ReadParquet`), and function prefixes (`read_`, `parquet_`, `iceberg_`, `sqlite_`, `postgres_`).
  - Supports `TablePolicy` RLS filtering (failing closed with `1=0` when a claim is missing), role-based column masking, and zero-copy PyArrow output (`execute_timed_arrow`).
  - `_to_arrow_table` already supports reading a single local `.parquet` `Path` via `pyarrow.parquet.read_table`.
- **Extensible connector registry** ([`src/hyperd/registry/connectors/factory.py`](../../src/hyperd/registry/connectors/factory.py)): `DefaultConnectorFactory` maps source types (`rest`, `mcp_http`, `dbhub`, `mcp_stdio`) to `SourceConnector` builders and supports Open/Closed registration via `register(source_type, builder)`.
- **Registry, config & RBAC** ([`src/hyperd/registry/unified.py`](../../src/hyperd/registry/unified.py), [`models.py`](../../src/hyperd/registry/models.py), [`config_loader.py`](../../src/hyperd/registry/config_loader.py), [`object_filter.py`](../../src/hyperd/registry/object_filter.py)): handle YAML `${VAR}` expansion, `db_config` merging, static schema projection, AST + regex SQL validation, defense-in-depth column stripping, and TTL result caching.

### Current Gaps

- **No pushdown scanning:** `DuckDBSandbox` eagerly reads entire local `.parquet` files into memory via `pyarrow.parquet.read_table` with no column projection or predicate pushdown.
- **No lakehouse connectors:** There are no `parquet`, `iceberg`, or `delta` source connectors or catalog adapters.
- **No storage/catalog config models:** `SourceConfig` and `_DB_CONNECTION_FIELDS` have no fields for object storage, table locations, catalog settings, or scan limits.
- **SQL validator dialect gap:** `_extract_sql_referenced_objects_ast` in `object_filter.py` iterates `("postgres", None, "tsql", "mysql")` and omits `"duckdb"`.
- **Sandbox function blocklist gap:** `_FORBIDDEN_FUNC_PREFIXES` in `duckdb.py` blocks `iceberg_` and `parquet_` but does not yet include `delta_` (e.g., `delta_scan`).
- **Dict boxing in registry:** `UnifiedRegistry.call_tool` always returns `list[dict[str, Any]]`, losing zero-copy Arrow efficiency for large analytical scans.
- **Connector-side `TablePolicy`:** `TablePolicy` is currently defined in `models.py` and consumed in `DuckDBSandbox`, but not yet pushed down or enforced inside `SourceConnector` implementations.

---

## 3. Core Architectural Principles

1. **Zero-trust user SQL**  
   Never enable `enable_external_access` in `DuckDBSandbox`, and never permit `read_parquet`, `iceberg_scan`, `delta_scan`, or other external table functions in user-submitted SQL. All storage access, catalog resolution, and file scanning run in trusted hyperd connector/storage code before governed datasets are registered in the sandbox.

2. **Pushdown-first governance**  
   Translate `DbConfig` permitted columns and `TablePolicy` row filters into PyArrow / PyIceberg / Delta scan projections and filter predicates *before* reading data files or row groups. `DuckDBSandbox` then applies final SQL evaluation, masking, timeout enforcement, and defense-in-depth row/column scoping.

3. **Optional dependency extras**  
   Keep base `hyperd` lightweight by shipping lakehouse/cloud dependencies as optional extras in `pyproject.toml`:
   - `parquet` / `cloud` — cloud object storage support (e.g., `fsspec`, `s3fs`, `gcsfs`, `adlfs`, or PyArrow native S3/GCS/Azure filesystem support).
   - `iceberg` — `pyiceberg>=0.8` (plus catalog/storage sub-extras as needed).
   - `delta` — `deltalake>=0.22`.
   - `lakehouse` — meta-extra bundling `parquet`/`cloud`, `iceberg`, and `delta`.

4. **Engine-agnostic & OCP-compliant**  
   Integrate exclusively through `SourceConnector` and `DefaultConnectorFactory`, exposing the standard `search_objects` and `execute_sql` tools (plus optional `list_snapshots` and time-travel parameters).

---

## 4. Phased Implementation Plan

### Phase 1 — Governed Parquet Support (Local & Object Storage)

**Config & Models** (`src/hyperd/registry/models.py`, `src/hyperd/registry/config_loader.py`)
- Add optional Pydantic models:
  - `StorageConfig` (backend/region/endpoint, credentials via `${VAR}` expansion, `root_uri` / `allowed_prefixes`, TLS/anon options).
  - `TableLocationConfig` (URI/path, partitioning scheme such as `hive`, optional glob/format hints) — either as `tables: dict[str, TableLocationConfig]` on `SourceConfig` or `location` on `DbObjectConfig`.
  - `ScanLimitsConfig` (`max_files_per_scan`, `max_rows_scanned`, `max_bytes_scanned`, `metadata_cache_ttl_sec`).
- Add the new fields to `SourceConfig` and `_DB_CONNECTION_FIELDS` in `config_loader.py` so they work inline in `connections.yaml` or inside `db_config` files.
- Support local files/directories, globs, Hive-style partitioned datasets, and cloud URIs (`s3://`, `gs://`, `az://`).

**Storage & Path Confinement** (`src/hyperd/storage/filesystem.py`)
- Introduce `StorageResolver` wrapping `pyarrow.fs` (`LocalFileSystem`, `S3FileSystem`, `GcsFileSystem`, `AzureFileSystem`).
- Enforce strict root-prefix confinement (`allowed_prefixes` and canonical path resolution) to block path traversal (`..`), symlinks escaping the configured root, and unauthorized bucket/prefix access.

**Parquet Connector** (`src/hyperd/registry/connectors/parquet.py`, `src/hyperd/registry/connectors/factory.py`)
- Register `"parquet"` in `DefaultConnectorFactory`.
- `probe()`: inspect Parquet footer metadata only (via `pyarrow.dataset.dataset` / `pyarrow.parquet.read_schema`, with zero data scans) to populate `cached_schema`, unless `db_schema.has_static_schema` is true.
- Expose `search_objects` and `execute_sql` tools compatible with `AllowBlockToolFilter` and `RoleBasedToolAuthorizer`.
- `call_tool("execute_sql", ...)`:
  1. Validate SQL and extract referenced logical tables.
  2. Resolve permitted columns (`DbConfig`) and `TablePolicy` row filter claim (`UserContext`; fail closed if missing).
  3. Build a `pyarrow.dataset.Scanner` with projection and predicate pushdown, enforcing `ScanLimitsConfig`.
  4. Register the scoped dataset in a per-request `DuckDBSandbox`, apply masking and timed execution, and return governed rows.

**Sandbox & SQL Validator Updates** (`src/hyperd/registry/object_filter.py`, `src/hyperd/sandbox/duckdb.py`)
- Add `"duckdb"` to the dialect tuple in `_extract_sql_referenced_objects_ast`.
- Add `"delta_"` (alongside `"iceberg_"` and `"parquet_"`) to `_FORBIDDEN_FUNC_PREFIXES` in `duckdb.py`.
- Extend `_to_arrow_table` / `load_and_scope_dataset` to accept `pyarrow.dataset.Dataset` and `pyarrow.RecordBatchReader` with optional column projection, filter pushdown, and `max_scan_rows` / `max_scan_bytes` settings on `SandboxConfig`.

### Phase 2 — Open Table Format Abstraction & Apache Iceberg Support

**Protocol Layer** (`src/hyperd/registry/lakehouse/protocols.py`)
- Define format-agnostic `OpenTableCatalog` and `OpenTableHandle` protocols:
  - `list_tables()`
  - `get_schema(table_name)`
  - `resolve_snapshot(table_name, snapshot_id=None, as_of_timestamp=None)`
  - `scan_to_arrow(table_name, columns, row_filter, snapshot, limits)`
- Build a shared `OpenTableSourceConnector` (`src/hyperd/registry/connectors/opentable.py`) that reuses the same governed SQL pipeline across Iceberg, Delta, and future formats (Hudi, Paimon).

**Iceberg Backend** (`src/hyperd/registry/lakehouse/iceberg.py`, `factory.py`)
- Register `"iceberg"` in `DefaultConnectorFactory`.
- Support catalog types: `rest`, `glue`, `hms`, `sql`, `nessie`, and `polaris`, with `${VAR}` auth credential expansion.
- Discover schemas directly from Iceberg table metadata, mapping primitive and nested Iceberg types to hyperd schema entries.
- Support snapshot and time-travel resolution (`snapshot_id` or `as_of_timestamp`), gated by an optional role list (e.g., `allow_time_travel_roles`).
- Push down `DbConfig` permitted columns to PyIceberg `selected_fields` and `TablePolicy` RLS claims to PyIceberg `row_filter` expressions for manifest/partition pruning and column projection.
- Support Iceberg v2 positional and equality delete files cleanly during scans.
- **Snapshot-aware caching:** include the resolved `snapshot_id` in cache keys (or use a short `metadata_cache_ttl_sec`) so newly committed snapshots are never shadowed by stale TTL cache entries.

### Phase 3 — Delta Lake Support & Multi-Table / Federated Governance

**Delta Backend** (`src/hyperd/registry/lakehouse/delta.py`, `factory.py`)
- Register `"delta"` in `DefaultConnectorFactory`.
- Support direct storage paths (`s3://`, `gs://`, `az://`, local) and catalog-resolved tables via `deltalake` (`delta-rs`).
- Support time travel by `version` or `timestamp` (subject to the same role gating as Iceberg).
- Use `DeltaTable.to_pyarrow_dataset()` for partition and file-statistics pruning, with deletion vector handling.

**Extensibility & Interoperability**
- Document extension points for **Apache Hudi**, **Apache XTable**, and Iceberg **UniForm** via `OpenTableCatalog` + `DefaultConnectorFactory.register(...)`.

**Cross-Source Federated Sandbox Queries (Optional)**
- Add a helper on `UnifiedRegistry` / `DuckDBSandbox` to register governed datasets from multiple sources (Parquet, Iceberg, Delta, MCP, REST) inside a single isolated `DuckDBSandbox` instance so analytical queries can join across them while each table remains scoped by its own `TablePolicy`.

### Phase 4 — Arrow-Native Execution & Production Hardening

- **Zero-copy Arrow registry API:** Add an optional `call_tool_arrow(...) -> pa.Table` capability on `SourceConnector` and `UnifiedRegistry` to avoid Python dict boxing for large analytical results.
- **Scan & resource guardrails:** Enforce `max_files_per_scan`, `max_rows_scanned`, `max_bytes_scanned`, separate `metadata_cache_ttl_sec`, DuckDB memory limits, and query timeouts consistently across all lakehouse connectors.
- **Security hardening:**
  - Scrub credentials, access keys, and bearer tokens from exception messages and logs.
  - Keep strict read-only enforcement (block DDL/DML, `COPY`, `ATTACH`, `INSTALL`, `LOAD`).
- **Auditability:** Emit structured audit log fields per query (`source_id`, `table`, `format`, `snapshot_id`/`version`, `files_scanned`, `rows_returned`, `user_id`, `tenant_id`).

---

## 5. Proposed YAML Configuration Examples

### Parquet (Local or S3 Partitioned Dataset)

```yaml
sources:
  - id: sales_parquet
    name: "Sales Parquet Lake"
    type: parquet
    storage:
      root_uri: "s3://analytics-lake/sales"
      region: "us-east-1"
      access_key_id: "${AWS_ACCESS_KEY_ID}"
      secret_access_key: "${AWS_SECRET_ACCESS_KEY}"
      allowed_prefixes: ["s3://analytics-lake/sales/"]
    scan_limits:
      max_files_per_scan: 200
      max_rows_scanned: 500000
      max_bytes_scanned: 268435456
    allowed_roles: ["admin", "finance_analyst", "viewer"]
    db_config: "db_configs/sales_parquet.yaml"
    tables:
      orders:
        location: "orders/"
        partitioning: hive
    policies:
      orders:
        row_filter_column: tenant_id
        row_filter_claim: tenant_id
        masked_columns:
          viewer: ["margin"]
```

### Apache Iceberg (REST Catalog)

```yaml
sources:
  - id: warehouse_iceberg
    name: "Iceberg Warehouse"
    type: iceberg
    catalog:
      type: rest
      uri: "https://catalog.example.com/iceberg"
      token: "${ICEBERG_TOKEN}"
      warehouse: "analytics"
      namespace: "finance"
    metadata_cache_ttl_sec: 30
    allow_time_travel_roles: ["admin", "auditor"]
    allowed_roles: ["admin", "finance_analyst", "auditor"]
    policies:
      revenue:
        row_filter_column: tenant_id
        row_filter_claim: tenant_id
        masked_columns:
          finance_analyst: ["customer_email"]
```

### Delta Lake (Cloud Path)

```yaml
sources:
  - id: events_delta
    name: "Events Delta Table"
    type: delta
    storage:
      root_uri: "s3://analytics-lake/delta"
      region: "us-east-1"
      allowed_prefixes: ["s3://analytics-lake/delta/"]
    tables:
      user_events:
        location: "user_events/"
    allow_time_travel_roles: ["admin"]
    allowed_roles: ["admin", "analyst"]
    policies:
      user_events:
        row_filter_column: tenant_id
        row_filter_claim: tenant_id
```

---

## 6. Expected File & Module Map

| Area | Path | Change |
| --- | --- | --- |
| Packaging | `pyproject.toml` | Add optional extras: `parquet`/`cloud`, `iceberg`, `delta`, `lakehouse` |
| Storage | `src/hyperd/storage/__init__.py` | New package export |
| Storage | `src/hyperd/storage/filesystem.py` | New `StorageResolver` wrapping `pyarrow.fs` with prefix confinement |
| Lakehouse | `src/hyperd/registry/lakehouse/__init__.py` | New package export |
| Lakehouse | `src/hyperd/registry/lakehouse/protocols.py` | New `OpenTableCatalog` / `OpenTableHandle` protocols |
| Lakehouse | `src/hyperd/registry/lakehouse/iceberg.py` | New PyIceberg backend |
| Lakehouse | `src/hyperd/registry/lakehouse/delta.py` | New `deltalake` (`delta-rs`) backend |
| Connectors | `src/hyperd/registry/connectors/parquet.py` | New Parquet `SourceConnector` |
| Connectors | `src/hyperd/registry/connectors/opentable.py` | New shared `OpenTableSourceConnector` |
| Connectors | `src/hyperd/registry/connectors/factory.py` | Register `"parquet"`, `"iceberg"`, `"delta"` |
| Registry | `src/hyperd/registry/models.py` | Add `StorageConfig`, `TableLocationConfig`, `CatalogConfig`, `ScanLimitsConfig`, optional `SourceConfig` fields |
| Registry | `src/hyperd/registry/config_loader.py` | Add new lakehouse/storage fields to `_DB_CONNECTION_FIELDS` |
| Registry | `src/hyperd/registry/object_filter.py` | Add `"duckdb"` dialect to `_extract_sql_referenced_objects_ast` |
| Registry | `src/hyperd/registry/protocols.py` | Optional Arrow-native connector capability |
| Registry | `src/hyperd/registry/unified.py` | Snapshot-aware cache keys, optional `call_tool_arrow`, federated sandbox helper |
| Sandbox | `src/hyperd/sandbox/duckdb.py` | Accept `pa.dataset.Dataset` / `pa.RecordBatchReader` with pushdown & scan limits; block `delta_` prefix |
| Examples | `examples/connections.yaml`, `examples/db_configs/` | Add Parquet, Iceberg, and Delta example configs |
| Tests | `tests/test_parquet_connector.py` | Offline Parquet unit & governance tests |
| Tests | `tests/test_iceberg_connector.py` | Offline SQLite-catalog PyIceberg tests |
| Tests | `tests/test_delta_connector.py` | Offline local `deltalake` tests |

---

## 7. Testing & Verification Strategy

All tests must run deterministically and offline using pytest's `tmp_path`:

- **`tests/test_parquet_connector.py`**
  - Single-file and Hive-partitioned Parquet discovery & queries.
  - Footer-only schema inference vs. static `db_schema` override.
  - Projection and predicate pushdown verification (confirm restricted columns and non-matching partitions/row groups are pruned).
  - Row-level security filtering (including missing-claim fail-closed `1=0`) and column masking.
  - Path traversal (`..`) and out-of-prefix URI rejection.
- **`tests/test_iceberg_connector.py`**
  - Local SQLite-catalog PyIceberg table setup.
  - Schema evolution (add/rename column across snapshots).
  - Snapshot listing and time travel (`snapshot_id` / `as_of_timestamp`) with role gating.
  - Manifest/partition pruning driven by `TablePolicy` and RBAC enforcement.
  - Snapshot-aware cache invalidation after new commits.
- **`tests/test_delta_connector.py`**
  - Local `deltalake` table creation, updates, and deletes.
  - Version and timestamp time travel with role gating.
  - RLS filtering and column masking.
- **Security regression tests**
  - User SQL calling `read_parquet(...)`, `iceberg_scan(...)`, or `delta_scan(...)` is rejected.
  - `SELECT *` is rejected when restricted columns exist on a table.
  - Missing tenant claim returns 0 rows (`1=0`).
  - `max_files_per_scan`, `max_rows_scanned`, and `max_bytes_scanned` abort oversized scans cleanly.

---

## 8. Open Design Decisions (To Finalize Before Phase 1)

1. **Scan engine choice:** PyArrow / PyIceberg / `delta-rs` scan layer vs. DuckDB native extensions (`httpfs`, `iceberg`, `delta`).  
   *Tradeoffs:* keeping scanning outside DuckDB preserves `enable_external_access=False`, avoids runtime extension downloads (important for Windows/offline deployments), and delegates Iceberg v2 deletes / Delta deletion vectors directly to their reference Python/Rust libraries; native DuckDB extensions can optimize certain joins/aggregations but expand the sandbox attack surface.
2. **Registry API shape:** Should `UnifiedRegistry` expose lakehouse queries exclusively through `call_tool("...__execute_sql", ...)`, add a dedicated Arrow-native `call_tool_arrow` / `query_source_arrow` method, or support both?
3. **Time-travel governance:** Should historical snapshots/versions always inherit the *current* `DbConfig` and `TablePolicy` rules, and which roles are permitted to pass `snapshot_id`, `version`, or `as_of_timestamp`?
4. **Nested type representation:** How should nested Arrow/Iceberg/Delta types (`struct`, `list`, `map`) be represented in `ColumnConfig.type` and returned by `get_cached_schemas_for_user()` (flattened strings vs. structured metadata, and whether column-level RBAC applies to nested sub-fields)?
