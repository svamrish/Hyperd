# Rust + Apache DataFusion Architecture & Rewrite Plan

> **Status:** Planned (not yet started)  
> **Scope:** Full pure-Rust rewrite of Hyper as a single-binary MCP gateway powered by Apache DataFusion and `rmcp`  
> **Python Archive:** The existing Python library (`hyper`) will be preserved on a `legacy-python` branch before Phase 0 replaces `main` with the Cargo workspace.  
> **Scope:** Full pure-Rust rewrite of hyperd as a single-binary MCP gateway powered by Apache DataFusion and `rmcp`  
> **Python Archive:** The existing Python library (`hyperd`) will be preserved on a `legacy-python` branch before Phase 0 replaces `main` with the Cargo workspace.  
> **Supersedes:** [`parquet-and-opentable.md`](parquet-and-opentable.md) (whose goals and governance requirements are folded into Phases 3–4 below).

---

## 1. Goals & Architectural Shift

Hyper evolves from a Python data governance library into a **single static binary MCP gateway (`hyperd`)** written in **Rust**, with **Apache DataFusion** as its composable, Arrow-native SQL and federation engine.
hyperd evolves from a Python data governance library into a **single static binary MCP gateway (`hyperd`)** written in **Rust**, with **Apache DataFusion** as its composable, Arrow-native SQL and federation engine.

Key architectural properties:

- **Single governed MCP endpoint** supporting both:
  - **Streamable HTTP** (`axum` + `rmcp`) for multi-tenant network deployments with per-request JWT authentication.
  - **`stdio`** (`rmcp`) for local developer tooling, desktop MCP hosts, and sidecar processes.
- **Unified data plane over heterogeneous sources:** Relational databases, REST/HTTP APIs, upstream MCP servers, local filesystems, network file shares (mounted SMB/NFS, with optional direct SMB), cloud object storage (`s3://`, `gs://`, `az://`), and open lakehouse table formats (**Apache Parquet**, **Apache Iceberg**, **Delta Lake**).
- **Pushdown-first governance:** RBAC, column projection, row-level security (RLS), and column redaction are enforced natively inside DataFusion's `TableProvider` and `ObjectStore` boundaries rather than bolted on as post-hoc string checks.
- **Zero-copy Arrow execution:** All connectors emit Apache Arrow `RecordBatch` streams directly into DataFusion and serialize only the bounded final result to MCP JSON responses.
- **Cross-source federation:** Because every structured source implements DataFusion's `TableProvider`, a single governed SQL query can join across PostgreSQL, Iceberg, Delta Lake, Parquet, and REST APIs while each table enforces its own `TablePolicy`.

---

## 2. Target Cargo Workspace Layout

> **Naming convention:** Workspace crates use the `hyperd-*` prefix and the CLI binary is named `hyperd` to avoid collisions with Rust's standard `hyper` HTTP crate (and `RUST_LOG=hyper=...` tracing noise) as well as the Hyper terminal. Folders use short names (`crates/auth`, …) while package names keep the `hyperd-*` prefix.

```text
Hyper/
hyperd/
├── Cargo.toml                  # Workspace root & shared dependency versions
├── Cargo.lock
├── rust-toolchain.toml         # Pinned Rust toolchain (edition 2024)
├── examples/
│   ├── connections.yaml        # Multi-source config (DB, REST, FS, lakehouse)
│   └── db_configs/
│       └── example_db.yaml
└── crates/
    ├── auth/                   # hyperd-auth — Immutable UserContext, JWT verification, fail-closed claim helpers
    ├── config/                 # hyperd-config — YAML models, ${VAR} expansion, db_config merging & validation
    ├── policy/                 # hyperd-policy — Hierarchical RBAC, sqlparser-rs AST guardrails, column/object filtering
    ├── engine/                 # hyperd-engine — Hardened DataFusion SessionContext, GovernedTableProvider, Arrow->JSON
    ├── storage/                # hyperd-storage — ConfinedObjectStore over object_store (local, shares, S3/GCS/Azure)
    ├── connectors/             # hyperd-connectors — Feature-gated connectors (SQL, REST, MCP, FS, Parquet, Iceberg, Delta)
    ├── registry/               # hyperd-registry — UnifiedRegistry: probing, health, catalog projection, federation, moka cache
    └── server/                 # hyperd-server — `hyperd` CLI binary & rmcp server (Streamable HTTP + stdio)
```

### Crate Responsibilities

| Crate | Core Responsibilities |
| :--- | :--- |
| **`hyperd-auth`** | Immutable `UserContext` (`user_id`, `tenant_id`, `roles`, `attributes`), `has_any_role` / `has_all_roles` (fail-closed on empty lists), `get_claim` (`tenant_id`, `user_id`, custom `attributes`), and `JwtAuthenticator` supporting `HS256`, `RS256`, `ES256`, and optional JWKS refresh. |
| **`hyperd-config`** | `serde` + `serde_yaml_ng` config models (`ConnectionsFile`, `SourceConfig`, `DbConfig`, `DbObjectConfig`, `ColumnConfig`, `TablePolicy`, `StorageConfig`, `CatalogConfig`, `ScanLimitsConfig`), recursive `${VAR}` env-var expansion, and `db_config` file merging with inline overrides. |
| **`hyperd-policy`** | Hierarchical RBAC inheritance (`source -> database -> object -> column`), static schema projection, `sqlparser-rs` AST read-only SQL validation (blocking DDL/DML, external scan functions, and `SELECT *` when restricted columns exist), and defense-in-depth column filtering. |
| **`hyperd-engine`** | Builds an ephemeral, per-request DataFusion `SessionContext` with isolated memory pool, disabled external table factories, and `tokio::time::timeout` stream cancellation. Provides `GovernedTableProvider` (projection pruning, fail-closed RLS `1=0` / pushdown filter injection with exact fallback `FilterExec`, and role-based column redaction) plus bounded Arrow `RecordBatch` -> JSON serialization. |
| **`hyperd-storage`** | Unified `object_store` factory (local filesystem, mounted SMB/NFS shares, S3, GCS, Azure, optional direct SMB feature) wrapped in `ConfinedObjectStore` enforcing canonical root-prefix confinement, `..` / symlink-escape rejection, and `ScanLimitsConfig` (`max_files_per_scan`, `max_bytes_scanned`). |
| **`hyperd-connectors`** | Feature-gated `SourceConnector` and DataFusion `TableProvider` implementations: relational DBs (`sqlx` for Postgres/MySQL/SQLite, `tiberius` for MSSQL), REST APIs (`reqwest` -> Arrow `RecordBatch` with numeric-string coercion), upstream MCP federation (`rmcp` client over `stdio` & Streamable HTTP/SSE), file/share datasets (Parquet, CSV, JSON/NDJSON + `list_files`/`read_file`), and lakehouse tables (**Apache Iceberg** via `iceberg-rust`/`iceberg-datafusion` and **Delta Lake** via `deltalake` DataFusion provider). |
| **`hyperd-registry`** | `UnifiedRegistry` coordinating concurrent startup probing, per-source health (`probing`, `ready`, `degraded`), per-user source/tool/schema authorization, cross-source federated SQL query planning, and `moka` TTL + snapshot-aware caching. |
| **`hyperd-server`** | Single `hyperd` CLI binary (`clap`) with `hyperd serve --transport http\|stdio`, `hyperd validate`, and `hyperd doctor`. Hosts the `rmcp` MCP server, Axum JWT middleware, response-size guardrails, and structured `tracing` audit logging. |

---

## 3. Governance & Security Invariants (Parity + Enhancements)

The rewrite preserves every security guarantee from the legacy Python implementation while closing existing gaps by moving enforcement into DataFusion's execution layer.

### Legacy Python -> Rust Mapping

| Legacy Python Module | Target Rust Crate(s) | Preserved Guarantee / Enhancement |
| :--- | :--- | :--- |
| `hyper.auth.context` (`UserContext`) | `hyperd-auth` | Immutable caller identity; `has_any_role` / `has_all_roles` fail closed on empty role sets. |
| `hyper.auth.jwt` (`JwtAuthenticator`) | `hyperd-auth` | Strict JWT verification requiring non-empty subject & tenant claims; adds asymmetric (`RS256`/`ES256`) & JWKS support. |
| `hyper.auth.fastapi` | `hyperd-server` | Replaced by Axum `tower` bearer-auth middleware attaching `UserContext` to HTTP request extensions. |
| `hyper.registry.config_loader` & `models` | `hyperd-config` | Identical YAML schema, `${VAR}` expansion, and `db_config` merging; adds `StorageConfig`, `CatalogConfig`, `TableLocationConfig`, `ScanLimitsConfig`. |
| `hyper.registry.authorization` | `hyperd-policy` | Source-level `allowed_roles`, tool `allow_tools` / `block_tools` (deny wins), and per-tool `tool_permissions`. |
| `hyper.registry.object_filter` | `hyperd-policy` | Hierarchical `database -> object -> column` RBAC; AST read-only validation; blocks `SELECT *` on tables with restricted columns; eliminates regex fallback fragility via `sqlparser-rs` across Postgres/MySQL/MSSQL/SQLite/Generic dialects. |
| `hyper.registry.unified` (`UnifiedRegistry`) | `hyperd-registry` | Concurrent probing, degraded-source isolation, static-schema discovery hiding, tenant+role+args TTL caching (upgraded to `moka` with snapshot/version cache keys). |
| `hyper.sandbox.duckdb` (`DuckDBSandbox`) | `hyperd-engine` | Per-request ephemeral DataFusion `SessionContext`, isolated memory pool, timeout cancellation, numeric-string Arrow coercion, zero-copy Arrow path, and `TablePolicy` RLS + masking. |
| `hyperd.auth.context` (`UserContext`) | `hyperd-auth` | Immutable caller identity; `has_any_role` / `has_all_roles` fail closed on empty role sets. |
| `hyperd.auth.jwt` (`JwtAuthenticator`) | `hyperd-auth` | Strict JWT verification requiring non-empty subject & tenant claims; adds asymmetric (`RS256`/`ES256`) & JWKS support. |
| `hyperd.auth.fastapi` | `hyperd-server` | Replaced by Axum `tower` bearer-auth middleware attaching `UserContext` to HTTP request extensions. |
| `hyperd.registry.config_loader` & `models` | `hyperd-config` | Identical YAML schema, `${VAR}` expansion, and `db_config` merging; adds `StorageConfig`, `CatalogConfig`, `TableLocationConfig`, `ScanLimitsConfig`. |
| `hyperd.registry.authorization` | `hyperd-policy` | Source-level `allowed_roles`, tool `allow_tools` / `block_tools` (deny wins), and per-tool `tool_permissions`. |
| `hyperd.registry.object_filter` | `hyperd-policy` | Hierarchical `database -> object -> column` RBAC; AST read-only validation; blocks `SELECT *` on tables with restricted columns; eliminates regex fallback fragility via `sqlparser-rs` across Postgres/MySQL/MSSQL/SQLite/Generic dialects. |
| `hyperd.registry.unified` (`UnifiedRegistry`) | `hyperd-registry` | Concurrent probing, degraded-source isolation, static-schema discovery hiding, tenant+role+args TTL caching (upgraded to `moka` with snapshot/version cache keys). |
| `hyperd.sandbox.duckdb` (`DuckDBSandbox`) | `hyperd-engine` | Per-request ephemeral DataFusion `SessionContext`, isolated memory pool, timeout cancellation, numeric-string Arrow coercion, zero-copy Arrow path, and `TablePolicy` RLS + masking. |
| `docs/plans/parquet-and-opentable.md` | `hyperd-storage`, `hyperd-connectors` | Native `object_store` confinement, pushdown-first Parquet/Iceberg/Delta scans, snapshot-aware caching, and role-gated time travel. |

### Non-Negotiable Security Invariants

1. **Zero-trust DataFusion sessions**
   - Every query runs in a fresh, request-scoped `SessionContext` with a bounded `FairSpillPool` / `GreedyMemoryPool` and **no** registered external table factories or filesystem URL handlers.
   - `sqlparser-rs` rejects all non-read statements (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `COPY`, `ATTACH`, `PRAGMA`, `SET`) and blocks external table/scan function prefixes (`read_`, `parquet_`, `iceberg_`, `delta_`, `sqlite_`, `postgres_`, `http_`).
   - Only pre-authorized `GovernedTableProvider` instances are registered inside the user's session catalog.

2. **Pushdown-first RLS & defense-in-depth (`GovernedTableProvider`)**
   - **Column projection:** Restricted columns are removed from the logical schema exposed by `GovernedTableProvider`—users cannot even reference or infer them, and `SELECT *` is rejected when restricted columns exist on the referenced table.
   - **Row-level security (RLS):** When `TablePolicy` specifies `row_filter_column` + `row_filter_claim`:
     - If the claim is missing from `UserContext`, inject an unconditional `false` predicate (`1 = 0`, fail-closed) and short-circuit without scanning underlying files when possible.
     - Otherwise, inject `<row_filter_column> = <claim_literal>` into the inner `TableProvider::scan` filters.
     - Check `supports_filters_pushdown`: whenever the inner provider reports `Inexact` or `Unsupported`, wrap the resulting physical plan in a DataFusion `FilterExec` enforcing the RLS predicate before returning a single row.
   - **Column redaction (`masked_columns`):** Preserves legacy Python semantics—if a user holds multiple roles, the **most permissive role wins** (intersection of masked column sets across the user's roles). Redacted columns are replaced with the configured `redaction_value` (e.g., `"***REDACTED***"`) via a projected Arrow expression.

3. **Strict storage confinement (`ConfinedObjectStore`)**
   - Resolves and canonicalizes configured `root_uri` and `allowed_prefixes` at startup.
   - Rejects `..` path traversal, absolute escapes, out-of-prefix URIs, and symlinks pointing outside the configured root directory.
   - Enforces `max_files_per_scan`, `max_bytes_scanned`, and `max_rows_scanned` before/during scanning.

4. **Governance-preserving time travel**
   - Lakehouse time-travel parameters (`snapshot_id`, `version`, `as_of_timestamp`) are gated by `allow_time_travel_roles`.
   - Historical snapshots/versions **always** execute under the *current* `DbConfig` RBAC and `TablePolicy` RLS/masking rules.

---

## 4. Single MCP Endpoint Contract & Transports

### CLI Surface (`hyperd-server`)

```bash
# Multi-tenant network gateway (Streamable HTTP + JWT bearer auth)
hyperd serve --transport http --bind 0.0.0.0:8080 --config connections.yaml

# Local single-user/dev MCP server (stdio + explicit identity flags/env)
hyperd serve --transport stdio --config connections.yaml

# Validate YAML configs, ${VAR} expansion, RBAC rules, and storage roots
hyperd validate --config connections.yaml

# Probe configured sources, verify credentials/paths, and report readiness
hyperd doctor --config connections.yaml
```

### Transport Auth & Identity

- **Streamable HTTP (`--transport http`):**
  - Requires `Authorization: Bearer <jwt>` on every MCP request (verified by `hyperd-auth`).
  - Derives an immutable `UserContext` per request; exposes `/healthz` (unauthenticated liveness) and `/readyz` (source readiness summary without secrets).
  - Applies per-request timeouts, bounded concurrency, and CORS configuration.
- **`stdio` (`--transport stdio`):**
  - Reads caller identity from configured environment/CLI flags (e.g., `HYPERD_STDIO_USER_ID`, `HYPERD_STDIO_TENANT_ID`, `HYPERD_STDIO_ROLES`, or a local JWT token via `HYPERD_STDIO_TOKEN`).
  - Fails closed if no identity is configured unless an explicit dev/local role config is provided.

### MCP Tool Catalog

| Tool | Purpose | Governance Behavior |
| :--- | :--- | :--- |
| `list_sources` | Lists sources authorized for the caller with current health (`ready` / `degraded`). | Filtered by `source.allowed_roles`. |
| `search_objects` / `get_schema` | Discovers objects, tables, views, and columns for one or all authorized sources. | Projects only authorized objects & columns; hides sensitive metadata when static schema is defined. |
| `execute_sql` | Executes read-only SQL against a single source (`source_id`) or across multiple sources (federated mode). | `sqlparser-rs` validation, per-request DataFusion session, `GovernedTableProvider` RLS/masking/projection, timeout & row/byte caps. |
| `list_files` / `read_file` | Browses and reads governed files from local filesystem or network file share sources. | Enforced by `ConfinedObjectStore`, allowed extensions/prefixes, RBAC, and byte caps. |
| `list_snapshots` | Lists Iceberg snapshots or Delta versions for a table. | Visible only to sources/roles with `allow_time_travel_roles`. |
| `<source_id>__<tool_name>` | Proxies authorized dynamic tools from REST APIs and upstream MCP servers. | Enforces `allow_tools` / `block_tools`, `tool_permissions`, and optional response row/column scoping. |

### Response Guardrails

- Bounded row count (`max_result_rows`, default e.g. `10_000`) and serialized payload cap (`max_response_bytes`, returning truncation metadata rather than OOMing MCP clients).
- Secret scrubbing on all error strings returned to clients and emitted in logs.

---

## 5. Lakehouse Architecture & Extensibility

DataFusion's trait architecture maps directly onto a modern open-table lakehouse without bypassing governance:

```text
MCP Client (LLM / Agent / App)
        │  Streamable HTTP (JWT) or stdio
        ▼
┌──────────────────────────────────────────────────────────┐
│  hyperd-server (rmcp + Axum)                             │
│  AuthN (hyperd-auth) -> Audit Logging (tracing/OTel)     │
└─────────────────────────┬────────────────────────────────┘
                          ▼
┌──────────────────────────────────────────────────────────┐
│  hyperd-registry (UnifiedRegistry + moka TTL/Snapshot)   │
│  RBAC + sqlparser-rs AST Guardrails (hyperd-policy)      │
└─────────────────────────┬────────────────────────────────┘
                          ▼
┌──────────────────────────────────────────────────────────┐
│  hyperd-engine (Ephemeral DataFusion SessionContext)     │
│  GovernedTableProvider (Projection + RLS + Masking)      │
└───────┬─────────────┬──────────────┬─────────────┬───────┘
        │             │              │             │
        ▼             ▼              ▼             ▼
  Relational DBs  REST / MCP   Parquet / CSV   Iceberg / Delta
  (sqlx/tiberius) (reqwest/    JSON (Listing-  (iceberg-rust /
                   rmcp)       Table)          deltalake)
                                     │             │
                                     └──────┬──────┘
                                            ▼
                               ┌─────────────────────────┐
                               │  hyperd-storage         │
                               │  ConfinedObjectStore    │
                               │  (local/shares/S3/GCS/  │
                               │   Azure)                │
                               └─────────────────────────┘
```

### How Lakehouse Features Plug In

- **Apache Parquet (local, shares, S3/GCS/Azure):** DataFusion `ListingTable` backed by `ConfinedObjectStore` provides Hive partition pruning, footer-only schema discovery, row-group statistics pruning, and column projection out of the box.
- **Apache Iceberg (`iceberg-rust` + `iceberg-datafusion`):** Catalog adapters (`rest`, `glue`, `hms`, `sql`, `nessie`, `polaris`) wrap Iceberg `TableProvider`s in `GovernedTableProvider`, pushing `DbConfig` column projections and `TablePolicy` RLS predicates down to Iceberg manifest/partition pruning while handling v2 positional/equality delete files.
- **Delta Lake (`deltalake` / `delta-rs`):** Wraps Delta's native DataFusion `TableProvider` (supporting deletion vectors and statistics pruning) inside `GovernedTableProvider`, backed by `ConfinedObjectStore` for local/cloud storage.
- **Snapshot-aware caching:** Cache keys in `hyperd-registry` incorporate `(tenant_id, sorted_roles, source_id, table_snapshots_or_versions, normalized_args)` so newly committed Iceberg snapshots or Delta versions are never shadowed by stale TTL entries.
- **Cross-source federation:** A single `execute_sql` call in federated mode registers authorized `GovernedTableProvider`s from multiple sources (e.g., `sales_db.customers`, `warehouse_iceberg.orders`, `events_delta.clicks`) under catalog/schema namespaces inside one ephemeral `SessionContext`.
- **Future formats (Hudi, Paimon, UniForm/XTable):** Plug in cleanly via a thin `OpenTableCatalog` / `TableProvider` trait adapter inside `hyperd-connectors` without modifying `hyperd-engine`, `hyperd-policy`, or `hyperd-server`.

---

## 6. Phased Rewrite & Delivery Plan

### Phase 0 — Archive Python & Scaffold Workspace
- Create and push a `legacy-python` branch preserving the current Python implementation, tests, and lockfile intact.
- Replace `main` with the Rust Cargo workspace skeleton (`Cargo.toml`, `rust-toolchain.toml`, empty crate stubs for all 8 crates, `.gitignore` for `target/`).
- Update `README.md` to reflect the Rust + DataFusion workspace layout and build/test commands.
- *Consumer migration note:* Any downstream Python workspace consuming `Hyper` as a local editable dependency should either temporarily pin `legacy-python` or transition to calling `hyperd` over MCP once Phase 2 lands.
- *Consumer migration note:* Any downstream Python workspace consuming `hyperd` as a local editable dependency should either temporarily pin `legacy-python` or transition to calling `hyperd` over MCP once Phase 2 lands.

### Phase 1 — Core Governance (`hyperd-auth`, `hyperd-config`, `hyperd-policy`)
- Implement `UserContext`, `JwtAuthenticator` (`HS256`/`RS256`/`ES256`, optional JWKS).
- Implement YAML config loading, `${VAR}` expansion, `db_config` merging, and lakehouse/storage config models.
- Implement hierarchical RBAC, static schema projection, `sqlparser-rs` AST read-only SQL validation, `SELECT *` blocking, and column filtering.
- Port all legacy Python `test_auth.py` and registry RBAC/SQL-guardrail tests to Rust `#[cfg(test)]` / integration tests.

### Phase 2 — DataFusion Engine, Registry & MCP Binary (`hyperd-engine`, `hyperd-registry`, `hyperd-server`)
- Build per-request hardened DataFusion `SessionContext`, `GovernedTableProvider` (projection, fail-closed RLS `1=0` + fallback `FilterExec`, most-permissive-role masking), numeric-string Arrow coercion, timeout cancellation, and bounded Arrow -> JSON serialization.
- Implement `UnifiedRegistry` with concurrent probing, health tracking, static schema projection, and `moka` TTL caching.
- Implement `hyperd` CLI (`serve`, `validate`, `doctor`) with `rmcp` over both **Streamable HTTP** (Axum JWT middleware) and **`stdio`**.
- Port `test_sandbox.py` and add end-to-end `rmcp` client tests over both transports.

### Phase 3 — Core Data Source Connectors (`hyperd-storage`, `hyperd-connectors`)
- Build `ConfinedObjectStore` (canonical root-prefix confinement, traversal/symlink protection, scan limits).
- Add **Local FS & mounted network file share** connectors (Parquet, CSV, JSON/NDJSON + `list_files` / `read_file`).
- Add **REST / HTTP API** connector (`reqwest` -> Arrow `RecordBatch`, dynamic tool registration).
- Add **Relational DB** connectors (`sqlx` Postgres/SQLite first, followed by MySQL and `tiberius` MSSQL as feature-gated adapters).
- Add **Upstream MCP federation** (`rmcp` client over `stdio` and Streamable HTTP/SSE).

### Phase 4 — Lakehouse & Federated Analytics
- Add Hive-partitioned Parquet datasets over S3/GCS/Azure via `object_store` feature flags.
- Add **Apache Iceberg** (`iceberg-rust` + `iceberg-datafusion`) and **Delta Lake** (`deltalake`) connectors wrapped in `GovernedTableProvider`.
- Add snapshot-aware cache keys, `list_snapshots` tool, and role-gated time travel (`snapshot_id`, `version`, `as_of_timestamp`).
- Enable cross-source federated `execute_sql` across multiple governed sources in one request-scoped DataFusion session.

### Phase 5 — Production Hardening & Packaging
- Secret scrubbing across logs, errors, and `hyperd doctor` output.
- Structured JSON audit logs (`tracing`) + optional OpenTelemetry exporter (`user_id`, `tenant_id`, `source_id`, `tables`, `snapshot_id`/`version`, `files_scanned`, `rows_returned`, `duration_ms`).
- Memory/timeout/scan-limit stress tests and security regression suite (traversal, symlink escapes, `read_parquet`/`delta_scan` injection, missing-claim RLS, `SELECT *` bypass attempts).
- Minimal multi-stage Docker image + release binaries for Linux/Windows/macOS.

---

## 7. Key Crate Dependencies & Feature Flags

| Area | Candidate Crates | Cargo Feature |
| :--- | :--- | :--- |
| Async runtime & HTTP | `tokio`, `axum`, `tower`, `tower-http` | default |
| MCP server & client | `rmcp` (Streamable HTTP + `stdio` + client) | default (`mcp-client` optional) |
| Query engine & Arrow | `datafusion`, `arrow`, `parquet` | default |
| Object storage | `object_store` | default (local); `cloud-s3`, `cloud-gcs`, `cloud-azure` |
| SQL AST & policy | `sqlparser` | default |
| Auth & JWT | `jsonwebtoken` (optional JWKS via `reqwest`) | default (`jwks` optional) |
| Config & CLI | `serde`, `serde_json`, `serde_yaml_ng`, `clap` | default |
| Caching & observability | `moka`, `tracing`, `tracing-subscriber`, `thiserror`, `anyhow` | default (`otel` optional) |
| Relational DBs | `sqlx` (`postgres`, `sqlite`, `mysql`), `tiberius` (`mssql`) | `db-postgres`, `db-sqlite`, `db-mysql`, `db-mssql` |
| REST connector | `reqwest` | `rest` |
| Lakehouse formats | `iceberg`, `iceberg-datafusion`, `deltalake` | `iceberg`, `delta` (bundle: `lakehouse`) |
| Direct SMB (future) | Native/protocol SMB adapter over `object_store` | `smb` |

Feature-gating cloud SDKs, DB drivers, and lakehouse crates keeps default builds fast and lightweight, while `--features full` (or container release builds) ships the complete gateway.

---

## 8. Verification & Testing Strategy

All unit and integration tests must run offline and deterministically using temporary directories (`tempfile`) and local fakes:

- **`hyperd-auth`:** Expired/tampered JWT rejection, missing `sub`/`tenant_id`, role extraction defaults, `has_any_role`/`has_all_roles` fail-closed behavior, `RS256`/`ES256` verification.
- **`hyperd-config`:** `${VAR}` expansion (including missing var behavior), `db_config` merging, invalid role/path/limit rejection.
- **`hyperd-policy`:** Hierarchical role inheritance, static schema projection, AST rejection of DDL/DML/external scan functions (`read_parquet`, `iceberg_scan`, `delta_scan`), `SELECT *` blocking with restricted columns, multi-statement injection rejection, dialect coverage (Postgres/MySQL/MSSQL/SQLite).
- **`hyperd-engine`:** Per-request isolation, `GovernedTableProvider` RLS pushdown + `Inexact` fallback `FilterExec`, missing-claim fail-closed `1=0`, most-permissive-role masking intersection, numeric-string coercion, timeout cancellation, memory limit enforcement, Arrow -> JSON truncation metadata.
- **`hyperd-storage`:** Path traversal (`..`), out-of-prefix URIs, symlink escapes, `max_files_per_scan` / `max_bytes_scanned` enforcement.
- **`hyperd-connectors`:** Local SQLite DB (`sqlx`), mock HTTP API (`wiremock`), local Parquet/CSV/JSON & Hive partitions, local Iceberg catalog (memory/SQLite), local Delta Lake tables (`deltalake` with updates/deletes/time travel), mock upstream MCP server.
- **`hyperd-server`:** End-to-end `rmcp` client tests over both `stdio` and Streamable HTTP verifying JWT auth enforcement, `list_sources`, `get_schema`, `execute_sql`, `list_files`/`read_file`, and cross-source joins.

---

## 9. Open Decisions to Confirm Before Phase 0/1

1. **Rust toolchain & edition:** Target Rust **edition 2024** (local toolchain is `rustc 1.96.0`) and define an MSRV policy?
2. **Phase 3 relational DB driver priority:** Start with **PostgreSQL + SQLite** first (`sqlx`), then add **MySQL** and **MSSQL (`tiberius`)**?
3. **File share (SMB) strategy:** Support **OS-mounted local/network paths** (NFS/SMB/local FS) in Phase 3 first, deferring direct `smb://` client auth (NTLM/Kerberos) until needed?
4. **Upstream Python consumer transition:** Pin existing Python consumers to the `legacy-python` branch temporarily, or wait to cut them over directly to the `hyperd` MCP endpoint after Phase 2?
