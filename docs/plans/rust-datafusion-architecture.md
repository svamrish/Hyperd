# Rust + Apache DataFusion Architecture

> **Status:** Implemented (Phases 0–5 complete on `main`)  
> **Scope:** Pure-Rust, single-binary governed MCP gateway powered by Apache DataFusion (`56.0.0`) and `rmcp` (`3.16.0`)

---

## 1. Goals & Architecture

`hyperd` is a **single static binary MCP gateway (`hyperd`)** written in **Rust** (`edition = "2024"`, `rust-version = "1.95"`, `unsafe_code = "forbid"`), with **Apache DataFusion** as its composable, Arrow-native SQL and federation engine.

Key architectural properties:

- **Single governed MCP endpoint** supporting both:
  - **Streamable HTTP** (`axum` + `rmcp`) for multi-tenant network deployments with per-request JWT authentication.
  - **`stdio`** (`rmcp`) for local developer tooling, desktop MCP hosts, and sidecar processes.
- **Unified data plane over heterogeneous sources:** Relational databases (SQLite, PostgreSQL), REST/HTTP APIs, upstream MCP servers, local filesystems, mounted network file shares (SMB/NFS), cloud object storage (`s3://`, `gs://`, `az://`), and open lakehouse table formats (**Apache Parquet**, **Delta Lake**, **Apache Iceberg**).
- **Pushdown-first governance:** RBAC, column projection, row-level security (RLS), and column redaction are enforced natively inside DataFusion's `TableProvider` and `ObjectStore` boundaries rather than bolted on as post-hoc string checks.
- **Zero-copy Arrow execution:** All connectors emit Apache Arrow (`60.2.0`) `RecordBatch` streams directly into DataFusion and serialize only the bounded final result to MCP JSON responses.
- **Cross-source federation:** Because every structured source implements DataFusion's `TableProvider`, a single governed SQL query can join across SQLite/PostgreSQL, Delta Lake, Iceberg, Parquet, and REST APIs while each table enforces its own `TablePolicy`.

---

## 2. Cargo Workspace Layout

> **Naming convention:** Workspace crates use the `hyperd-*` prefix and the CLI binary is named `hyperd` to avoid collisions with Rust's standard `hyper` HTTP crate (and `RUST_LOG=hyper=...` tracing noise) as well as the Hyper terminal. Folders use short names (`crates/core`, …) while package names keep the `hyperd-*` prefix.
>
> **Crate consolidation:** Originally sketched as 8 crates, the workspace was consolidated into **4 crates** to keep build overhead low: `hyperd-auth` + `hyperd-config` + `hyperd-policy` → `hyperd-core` (`auth`, `config`, `policy` modules), `hyperd-storage` → `hyperd-engine::storage`, and `hyperd-registry` → `hyperd-server::registry`.

```text
Hyperd/
├── Cargo.toml                  # Workspace root, shared dependencies & `unsafe_code = "forbid"`
├── Cargo.lock
├── Dockerfile                  # Multi-stage rust:1.95 -> distroless/cc-debian12:nonroot image
├── .dockerignore
├── examples/
│   ├── connections.yaml        # Multi-source config (DB, REST, FS, lakehouse)
│   └── db_configs/
│       └── example_db.yaml
└── crates/
    ├── core/                   # hyperd-core — auth, config (incl. secret scrubbing), policy
    ├── engine/                 # hyperd-engine — DataFusion SessionContext, GovernedTableProvider, ConfinedObjectStore
    ├── connectors/             # hyperd-connectors — Feature-gated SQL, REST, MCP, FS, Parquet, Delta, Iceberg
    └── server/                 # hyperd-server — UnifiedRegistry, audit logging, `hyperd` CLI & rmcp server (HTTP + stdio)
```

### Crate Responsibilities

| Crate | Core Responsibilities |
| :--- | :--- |
| **`hyperd-core`** | `auth` (immutable `UserContext`, fail-closed role/claim helpers, JWT verification for `HS256`/`RS256`/`ES256` with 32-byte min HS secret and required `exp`), `config` (`serde` + `serde_yaml_ng` with `deny_unknown_fields`, `${VAR}` env expansion, `db_config` merging, `Secret` redaction, `scrub_secrets()`), and `policy` (hierarchical RBAC, static schema projection, `sqlparser 0.64.0` AST-only read-only SQL validation, row/column policies). |
| **`hyperd-engine`** | Builds an ephemeral, per-request DataFusion `56.0.0` `SessionContext` with isolated `FairSpillPool`, disabled external table factories, and `tokio::time::timeout` cancellation. Provides `GovernedTableProvider` (projection pruning, fail-closed `EmptyExec` RLS + pushdown filter injection with defense-in-depth `FilterExec`, and role-based column redaction), vectorized Arrow numeric-string coercion, bounded `ArrayWriter` JSON serialization, and `storage` (`ConfinedObjectStore` over `object_store 0.14.3` with root-prefix confinement, symlink-escape rejection, cloud backends, and scan limits). |
| **`hyperd-connectors`** | Feature-gated `SourceConnector` and DataFusion `TableProvider` implementations: relational DBs (`sqlx 0.9.1` for SQLite & PostgreSQL), REST APIs (`reqwest 0.13.5` -> Arrow `RecordBatch`), upstream MCP federation (`rmcp 3.16.0` client over `stdio` & Streamable HTTP), file/share datasets (Parquet incl. recursive Hive partitions, CSV, JSON/NDJSON + `list_files`/`read_file`), and native DataFusion 56 lakehouse connectors (`OpenTableCatalog`, `DeltaLakeConnector` replaying `_delta_log/*.json`, `IcebergConnector` reading `metadata/*.metadata.json`, snapshot listing, and time travel). |
| **`hyperd-server`** | `registry` (`UnifiedRegistry` coordinating concurrent startup probing, `Ready`/`Degraded` isolation with secret scrubbing, per-user authorization, cross-source federated SQL, and `moka` TTL + snapshot-aware caching), `audit` (structured scrubbed `hyperd::audit` tracing events), and the single `hyperd` CLI binary (`clap`: `serve --transport http\|stdio`, `validate`, `doctor`, `--log-format pretty\|json`) hosting the `rmcp` MCP server and Axum JWT middleware. |

---

## 3. Governance & Security Invariants

Governance is enforced natively across authentication, configuration, AST policy validation, DataFusion query execution, and confined object storage.

### Governance Module Breakdown

| Concern | Rust Crate(s) | Enforced Guarantee |
| :--- | :--- | :--- |
| Caller identity (`UserContext`) | `hyperd-core::auth` | Immutable caller identity; `has_any_role` / `has_all_roles` fail closed on empty role sets. |
| JWT authentication (`JwtAuthenticator`) | `hyperd-core::auth` | Strict JWT verification requiring non-empty subject & tenant claims, `exp` validation, and 32-byte min HS secret; supports `HS256`/`RS256`/`ES256`. |
| HTTP auth middleware | `hyperd-server` | Axum `tower` bearer-auth middleware attaching `UserContext` to HTTP request extensions. |
| Configuration & secrets | `hyperd-core::config` | Strict YAML schema with `deny_unknown_fields`, `${VAR}` expansion, `db_config` merging, `Secret`, `scrub_secrets()`, and `StorageConfig` / `CatalogConfig` / `TableLocationConfig` / `ScanLimitsConfig`. |
| Source & tool authorization | `hyperd-core::policy` | Source-level `allowed_roles`, tool `allow_tools` / `block_tools` (deny wins), and per-tool `tool_permissions`. |
| Object/column RBAC & SQL guardrails | `hyperd-core::policy` | Hierarchical `database -> object -> column` RBAC; AST-only read-only validation; blocks `SELECT *` on tables with restricted columns via `sqlparser 0.64.0` across Postgres/MySQL/MSSQL/SQLite/Generic dialects. |
| Source registry & caching (`UnifiedRegistry`) | `hyperd-server::registry` | Concurrent probing, degraded-source isolation (with secret scrubbing), static-schema discovery hiding, and `moka` tenant+role+snapshot+args TTL caching. |
| Query sandbox & execution | `hyperd-engine` | Per-request ephemeral DataFusion `SessionContext`, isolated `FairSpillPool`, timeout cancellation, vectorized Arrow numeric-string coercion, zero-copy Arrow path, and `TablePolicy` RLS + masking. |
| Storage & lakehouse confinement | `hyperd-engine::storage`, `hyperd-connectors::lakehouse` | Native `object_store` confinement, pushdown-first Parquet/Delta/Iceberg scans, snapshot-aware caching, and role-gated time travel. |

### Non-Negotiable Security Invariants

1. **Zero-trust DataFusion sessions**
   - Every query runs in a fresh, request-scoped `SessionContext` with a bounded `FairSpillPool` and **no** registered external table factories or filesystem URL handlers.
   - `sqlparser` rejects all non-read statements (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `COPY`, `ATTACH`, `PRAGMA`, `SET`), rejects multi-statement SQL, and blocks external table/scan function prefixes (`read_`, `parquet_`, `iceberg_`, `delta_`, `sqlite_`, `postgres_`, `http_`).
   - Only pre-authorized `GovernedTableProvider` instances are registered inside the user's session catalog.

2. **Pushdown-first RLS & defense-in-depth (`GovernedTableProvider`)**
   - **Column projection:** Restricted columns are removed from the logical schema exposed by `GovernedTableProvider`—users cannot reference or infer them, and `SELECT *` is rejected when restricted columns exist on the referenced table.
   - **Row-level security (RLS):** When `TablePolicy` specifies `row_filter_column` + `row_filter_claim`:
     - If the claim is missing from `UserContext`, short-circuits with `EmptyExec` (fail-closed, 0 rows) without scanning underlying data.
     - Otherwise, injects `<row_filter_column> = <claim_literal>` into the inner `TableProvider::scan` filters.
     - Checks `supports_filters_pushdown`: whenever the inner provider reports `Inexact` or `Unsupported`, wraps the resulting physical plan in a DataFusion `FilterExec` enforcing the RLS predicate before returning a single row.
   - **Column redaction (`masked_columns`):** If a user holds multiple roles, the **most permissive role wins** (intersection of masked column sets across the user's roles). Redacted columns are replaced with the configured `redaction_value` (e.g., `"***REDACTED***"`) via a projected Arrow expression.

3. **Strict storage confinement (`ConfinedObjectStore`)**
   - Resolves and canonicalizes configured `root_uri` and `allowed_prefixes` at startup.
   - Rejects `..` path traversal, absolute escapes, out-of-prefix URIs, and symlinks pointing outside the configured root directory.
   - Enforces `max_files_per_scan`, `max_bytes_scanned`, and `max_rows_scanned` before/during scanning.

4. **Governance-preserving time travel**
   - Lakehouse time-travel parameters (`snapshot_id`, `version`, `as_of_timestamp_ms`) are gated by `allow_time_travel_roles`.
   - Historical snapshots/versions **always** execute under the *current* `DbConfig` RBAC and `TablePolicy` RLS/masking rules.

---

## 4. Single MCP Endpoint Contract & Transports

### CLI Surface (`hyperd-server`)

```bash
# Multi-tenant network gateway (Streamable HTTP + JWT bearer auth + JSON logs)
hyperd serve --transport http --bind 0.0.0.0:8080 --config connections.yaml --log-format json

# Local single-user/dev MCP server (stdio + explicit identity flags/env)
hyperd serve --transport stdio --config connections.yaml

# Validate YAML configs, ${VAR} expansion, RBAC rules, and storage roots
hyperd validate --config connections.yaml

# Probe configured sources, verify credentials/paths, and report readiness
hyperd doctor --config connections.yaml
```

### Transport Auth & Identity

- **Streamable HTTP (`--transport http`):**
  - Requires `Authorization: Bearer <jwt>` on every `/mcp` request (verified by `hyperd-core::auth`).
  - Derives an immutable `UserContext` per request; exposes `/healthz` (unauthenticated liveness) and `/readyz` (source readiness summary with secret scrubbing).
  - Enforces `rmcp` DNS-rebinding `Host` header validation.
- **`stdio` (`--transport stdio`):**
  - Reads caller identity from configured environment/CLI flags (`HYPERD_STDIO_USER_ID`, `HYPERD_STDIO_TENANT_ID`, `HYPERD_STDIO_ROLES`, or a local JWT via `HYPERD_STDIO_TOKEN`).
  - Fails closed if no identity is configured.

### MCP Tool Catalog

| Tool | Purpose | Governance Behavior |
| :--- | :--- | :--- |
| `list_sources` | Lists sources authorized for the caller with current health (`ready` / `degraded`). | Filtered by `source.allowed_roles`; degraded error strings scrubbed. |
| `get_schema` | Discovers objects, tables, views, and columns for an authorized source. | Projects only authorized objects & columns; hides sensitive metadata when static schema is defined. |
| `execute_sql` | Executes read-only SQL against a single source (`source_id`) or across multiple sources (federated mode), with optional lakehouse time-travel parameters. | `sqlparser` validation, per-request DataFusion session, `GovernedTableProvider` RLS/masking/projection, timeout & row/byte caps. |
| `list_files` / `read_file` | Browses and reads governed files from local filesystem or network file share sources. | Enforced by `ConfinedObjectStore`, allowed prefixes, RBAC, and byte caps. |
| `list_snapshots` | Lists Delta versions or Iceberg snapshots for a lakehouse table. | Visible only to sources/roles with `allow_time_travel_roles`. |
| `<source_id>__<tool_name>` | Proxies authorized dynamic tools from REST APIs and upstream MCP servers. | Enforces `allow_tools` / `block_tools` and `tool_permissions`. |

### Response & Logging Guardrails

- Bounded row count (`max_result_rows`, default `10_000`) and serialized payload cap (`max_response_bytes`, returning truncation metadata rather than OOMing MCP clients).
- `scrub_secrets()` applied to all error strings returned to clients, degraded-source statuses, and `hyperd::audit` structured log events (`--log-format json` / `HYPERD_LOG_FORMAT=json`).

---

## 5. Lakehouse Architecture & Extensibility

DataFusion's trait architecture maps directly onto an open-table lakehouse without bypassing governance:

```text
MCP Client (LLM / Agent / App)
        │  Streamable HTTP (JWT) or stdio
        ▼
┌──────────────────────────────────────────────────────────┐
│  hyperd-server (rmcp 3.16 + Axum 0.8)                    │
│  AuthN (hyperd-core::auth) -> Audit (hyperd::audit JSON) │
└─────────────────────────┬────────────────────────────────┘
                          ▼
┌──────────────────────────────────────────────────────────┐
│  hyperd-server::registry (UnifiedRegistry + moka cache)  │
│  RBAC + sqlparser AST Guardrails (hyperd-core::policy)   │
└─────────────────────────┬────────────────────────────────┘
                          ▼
┌──────────────────────────────────────────────────────────┐
│  hyperd-engine (Ephemeral DataFusion 56 SessionContext)  │
│  GovernedTableProvider (Projection + RLS + Masking)      │
└───────┬─────────────┬──────────────┬─────────────┬───────┘
        │             │              │             │
        ▼             ▼              ▼             ▼
  Relational DBs  REST / MCP   Parquet / CSV   Delta / Iceberg
  (sqlx: SQLite,  (reqwest /   JSON + Hive     (OpenTableCatalog:
   PostgreSQL)     rmcp)       ListingTable)   _delta_log +
                                               Iceberg metadata)
                                     │             │
                                     └──────┬──────┘
                                            ▼
                               ┌─────────────────────────┐
                               │  hyperd-engine::storage │
                               │  ConfinedObjectStore    │
                               │  (local/shares/S3/GCS/  │
                               │   Azure)                │
                               └─────────────────────────┘
```

### How Lakehouse Features Work

- **Apache Parquet (local, mounted shares, S3/GCS/Azure):** DataFusion `ListingTable` backed by `ConfinedObjectStore` provides recursive Hive-partitioned directory discovery, footer-only schema discovery, row-group statistics pruning, and column projection out of the box.
- **Native DataFusion 56 Delta Lake & Apache Iceberg (`OpenTableCatalog`):** Because `datafusion 56.0.0` (`arrow 60.2.0`, `object_store 0.14.3`) is ahead of `deltalake 1.1.2` (`datafusion 55`) and `iceberg-datafusion 0.11.0` (`datafusion 54`), `hyperd-connectors::lakehouse` implements native `_delta_log/*.json` replay (`DeltaLakeConnector`) and `metadata/*.metadata.json` resolution (`IcebergConnector`) directly on DataFusion 56 + `ConfinedObjectStore` behind the `OpenTableCatalog` trait. This eliminates multi-version Arrow/DataFusion dependency conflicts while supporting snapshot/version listing, role-gated time travel (`version`, `snapshot_id`, `as_of_timestamp_ms`), and `GovernedTableProvider` wrapping.
- **Snapshot-aware caching:** `SourceConnector::snapshot_key()` is wired into `UnifiedRegistry`'s `moka` cache key `(tenant_id, sorted_roles, source_id, snapshot_key, normalized_args)` so newly committed Delta versions or Iceberg snapshots are never shadowed by stale TTL entries.
- **Cross-source federation:** A single `execute_sql` call in federated mode registers authorized `GovernedTableProvider`s from multiple sources under catalog/schema namespaces inside one ephemeral `SessionContext`.
- **Future formats & catalogs:** External Iceberg REST/Glue/Polaris catalogs, Delta deletion-vector extensions, Hudi, or Paimon can plug in cleanly behind `OpenTableCatalog` inside `hyperd-connectors` without modifying `hyperd-engine`, `hyperd-core::policy`, or `hyperd-server`.

---

## 6. Phased Delivery Summary

### Phase 0 — Scaffold Workspace (✅ complete)
- Scaffolded the pure-Rust 4-crate Cargo workspace (`Cargo.toml`, `edition = "2024"`, `unsafe_code = "forbid"`).
- Documented the Rust + DataFusion workspace layout and build/test commands in `README.md`.

### Phase 1 — Core Governance (`hyperd-core`: `auth`, `config`, `policy`) (✅ complete)
- Implemented `UserContext`, `JwtAuthenticator` (`HS256`/`RS256`/`ES256`, 32-byte min HS secret, required `exp`).
- Implemented YAML config loading with `deny_unknown_fields`, `${VAR}` expansion, `db_config` merging, `Secret`, and storage/lakehouse config models.
- Implemented hierarchical RBAC, static schema projection, `sqlparser 0.64.0` AST-only read-only SQL validation, `SELECT *` blocking, and row/column policy resolution.

### Phase 2 — DataFusion Engine, Registry & MCP Binary (`hyperd-engine`, `hyperd-server`) (✅ complete)
- Built per-request hardened DataFusion `56.0.0` `SessionContext` (`FairSpillPool` + `tokio::time::timeout`), `GovernedTableProvider` (projection, fail-closed `EmptyExec` RLS + pushdown + `FilterExec` fallback, most-permissive-role masking), vectorized Arrow numeric-string coercion, and bounded JSON serialization.
- Implemented `UnifiedRegistry` with concurrent probing, `Ready`/`Degraded` isolation, static schema projection, cross-source `execute_federated_sql`, and `moka` TTL caching.
- Implemented `hyperd` CLI (`serve`, `validate`, `doctor`) with `rmcp 3.16.0` over both **Streamable HTTP** (Axum JWT middleware + `/healthz` + `/readyz`) and **`stdio`**.

### Phase 3 — Core Data Source Connectors (`hyperd-engine::storage`, `hyperd-connectors`) (✅ complete)
- Built `ConfinedObjectStore` over `object_store 0.14.3` (canonical root-prefix confinement, `..`/symlink-escape protection, `allowed_prefixes`, `ScanLimitsConfig`).
- Added `FileShareConnector` (Parquet, CSV, JSON/NDJSON + built-in `list_files` / `read_file` MCP tools), `RestConnector` (`reqwest 0.13.5`), `SqlConnector` (`sqlx 0.9.1`: SQLite + PostgreSQL), and `McpUpstreamConnector` (`rmcp` client over `stdio` & Streamable HTTP), all auto-wired in `UnifiedRegistry`.

### Phase 4 — Lakehouse & Federated Analytics (✅ complete)
- Added cloud `object_store` backends (`cloud-s3`, `cloud-gcs`, `cloud-azure`, `cloud`) to `ConfinedObjectStore`.
- Added recursive Hive-partitioned Parquet directory support to `FileShareConnector`.
- Added native DataFusion 56 `OpenTableCatalog`, `DeltaLakeConnector`, and `IcebergConnector`, plus `list_snapshots`, role-gated time travel (`version`, `snapshot_id`, `as_of_timestamp_ms`), and `SourceConnector::snapshot_key()` cache-key integration.

### Phase 5 — Production Hardening & Packaging (✅ complete)
- Added `scrub_secrets()` across degraded-source errors, MCP error responses, and audit logs.
- Added structured `hyperd::audit` logging (`AuditEvent` + `record_audit()`) and `--log-format <pretty|json>` (`HYPERD_LOG_FORMAT`).
- Added end-to-end security regression tests (`security_regression.rs`) covering secret/DSN scrubbing, missing-claim RLS, `SELECT *` bypasses, multi-statement injection, external scan function injection (`read_parquet`/`delta_scan`/`iceberg_scan`), and `../` path traversal.
- Added multi-stage `Dockerfile` (`rust:1.95-slim-bookworm` → `gcr.io/distroless/cc-debian12:nonroot`) and `.dockerignore`.

---

## 7. Key Crate Dependencies & Feature Flags

| Area | Pinned Crates | Cargo Feature |
| :--- | :--- | :--- |
| Async runtime & HTTP | `tokio 1`, `axum 0.8.9`, `tower 0.5`, `http 1` | default |
| MCP server & client | `rmcp 3.16.0` (Streamable HTTP + `stdio` + client) | default (`mcp-upstream` in `hyperd-connectors`) |
| Query engine & Arrow | `datafusion 56.0.0` (Arrow `60.2.0`) | default |
| Object storage | `object_store 0.14.3` | default (local); `cloud-s3`, `cloud-gcs`, `cloud-azure`, `cloud` |
| SQL AST & policy | `sqlparser 0.64.0` | default |
| Auth & JWT | `jsonwebtoken 9.3` | default |
| Config & CLI | `serde 1`, `serde_json 1`, `serde_yaml_ng 0.10.0`, `clap 4.6.10` | default |
| Caching & observability | `moka 0.12.16`, `tracing 0.1`, `tracing-subscriber 0.3` (`json`, `env-filter`) | default |
| Relational DBs | `sqlx 0.9.1` (`sqlite`, `postgres`) | `db-sqlite`, `db-postgres` (default) |
| REST connector | `reqwest 0.13.5` | `rest` (default) |
| Files & lakehouse | Native DataFusion 56 + `ConfinedObjectStore` (`files`, `_delta_log`, Iceberg metadata) | `files`, `lakehouse` (default) |

---

## 8. Verification & Testing Strategy

All unit and integration tests run offline and deterministically using temporary directories (`tempfile`) and local fakes (`wiremock`, in-process SQLite, local Delta/Iceberg fixtures, in-process Axum/rmcp servers). Current suite: **42 passed, 0 failed**.

- **`hyperd-core` (17 tests):** JWT verification (`HS256`/`RS256`/`ES256`, expiry, tampering, missing claims, short secret), YAML config & `${VAR}` expansion, `db_config` merging, example config validation, `scrub_secrets()`, hierarchical RBAC, static schema projection, AST rejection of DDL/DML/multi-statement/external scan functions, and `SELECT *` blocking.
- **`hyperd-engine` (10 tests):** Per-request isolation, `GovernedTableProvider` RLS pushdown + `FilterExec` fallback, missing-claim fail-closed `EmptyExec`, most-permissive-role masking intersection, numeric-string coercion, timeout/memory limits, bounded JSON serialization, and `ConfinedObjectStore` path traversal / prefix / scan-limit enforcement.
- **`hyperd-connectors` (7 tests):** Local SQLite DB (`sqlx`), mock HTTP API (`wiremock`), local/Hive Parquet & CSV/JSON files, native Delta Lake & Iceberg snapshots + time travel + `snapshot_key()`.
- **`hyperd-server` (8 tests):** CLI argument/config parsing, end-to-end `rmcp` client tests over Streamable HTTP (JWT auth, `list_sources`, `get_schema`, `execute_sql`, `list_files`/`read_file`, cross-source joins), and `security_regression` E2E guardrails.

---

## 9. Resolved Decisions & Future Extensions

### Resolved Decisions
1. **Rust toolchain & edition:** Rust **edition 2024**, MSRV **`1.95`**, workspace-wide `unsafe_code = "forbid"`.
2. **Workspace layout:** Consolidated from 8 sketched crates to **4 crates** (`hyperd-core`, `hyperd-engine`, `hyperd-connectors`, `hyperd-server`).
3. **Relational DB priority:** Shipped **SQLite + PostgreSQL** (`sqlx 0.9.1`) first.
4. **File shares:** Shipped **OS-mounted local/network paths** (NFS/SMB/local FS) via `ConfinedObjectStore`.
5. **Lakehouse engine alignment:** Implemented native DataFusion 56 `_delta_log` and Iceberg metadata readers behind `OpenTableCatalog` to avoid multi-version DataFusion/Arrow conflicts.

### Potential Future Extensions
- Additional relational DB adapters (`db-mysql` via `sqlx`, `db-mssql` via `tiberius`).
- Direct protocol SMB (`smb://`) client adapter with NTLM/Kerberos auth.
- Remote JWKS endpoint fetching (`jwks` feature) and OpenTelemetry OTLP exporter (`otel` feature).
- External Iceberg catalog adapters (REST, Glue, Polaris, Nessie) and upstream `deltalake`/`iceberg-datafusion` upgrades once aligned on DataFusion 56+.
