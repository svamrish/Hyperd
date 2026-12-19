# hyperd

**hyperd** is a **single, governed Model Context Protocol (MCP) endpoint** written in **Rust** and powered by **Apache DataFusion**. It is designed to unify heterogeneous enterprise data sources—relational databases, REST/HTTP APIs, network file shares, local filesystems, and open lakehouse tables—behind one policy-enforced binary supporting both **Streamable HTTP** (multi-tenant JWT) and **`stdio`** transports.

> **Status:** Phase 0 Cargo workspace scaffold is complete. Core governance, DataFusion execution, MCP server, and connectors are being built incrementally across Phases 1–5 (see [architecture plan](docs/plans/rust-datafusion-architecture.md)).  
> **Legacy Python Library:** The previous Python implementation (`hyperd`) is archived on the [`legacy-python`](https://github.com/svamrish/hyperd/tree/legacy-python) branch.

## Workspace Architecture

All workspace crates use the `hyperd-*` prefix and the CLI binary is named `hyperd` to avoid collisions with Rust's `hyper` HTTP crate and the Hyper terminal.

| Crate | Purpose | Planned Phase |
| :--- | :--- | :--- |
| [`crates/hyperd-auth`](crates/hyperd-auth) | Immutable `UserContext`, fail-closed role/claim helpers, and JWT verification (`HS256`/`RS256`/`ES256`, optional JWKS) | Phase 1 |
| [`crates/hyperd-config`](crates/hyperd-config) | YAML config models, `${VAR}` expansion, `db_config` merging, storage/catalog/scan-limit configs | Phase 1 |
| [`crates/hyperd-policy`](crates/hyperd-policy) | Hierarchical RBAC (`source -> database -> object -> column`), static schema projection, `sqlparser-rs` AST SQL guardrails | Phase 1 |
| [`crates/hyperd-engine`](crates/hyperd-engine) | Hardened per-request DataFusion `SessionContext`, `GovernedTableProvider` (projection, fail-closed RLS `1=0`, masking), bounded Arrow-to-JSON | Phase 2 |
| [`crates/hyperd-storage`](crates/hyperd-storage) | `ConfinedObjectStore` over `object_store` (local FS, mounted SMB/NFS shares, S3/GCS/Azure) with path confinement & scan limits | Phase 3 |
| [`crates/hyperd-connectors`](crates/hyperd-connectors) | Feature-gated adapters for SQL DBs, REST APIs, upstream MCP servers, files/shares, Parquet, Iceberg, and Delta Lake | Phases 3–4 |
| [`crates/hyperd-registry`](crates/hyperd-registry) | `UnifiedRegistry` for probing, health tracking, catalog projection, cross-source federation, and `moka` TTL/snapshot caching | Phase 2 |
| [`crates/hyperd-server`](crates/hyperd-server) | Single `hyperd` CLI binary (`serve`, `validate`, `doctor`) & `rmcp` MCP server (Streamable HTTP + `stdio`) | Phase 2 |

## Data Sources (Planned)

| Source Type | Connectors / Scope | Planned Phase |
| :--- | :--- | :--- |
| **Local Filesystems & Network File Shares** | Local directories and mounted SMB/NFS shares (Parquet, CSV, JSON/NDJSON + `list_files`/`read_file`) via `ConfinedObjectStore` | Phase 3 |
| **REST / HTTP APIs** | `reqwest` connector emitting Arrow `RecordBatch` with dynamic tool registration | Phase 3 |
| **Relational Databases** | `sqlx` (PostgreSQL, SQLite, MySQL) and `tiberius` (MSSQL) feature-gated connectors | Phase 3 |
| **Upstream MCP Servers** | `rmcp` client federation over `stdio` and Streamable HTTP/SSE | Phase 3 |
| **Parquet & Open Table Formats** | Cloud Hive-partitioned Parquet, Apache Iceberg (`iceberg-rust`), and Delta Lake (`deltalake`) with pushdown & time travel | Phase 4 |

## Development

Requires Rust `1.85+` (edition `2024`; see [`rust-toolchain.toml`](rust-toolchain.toml)):

```bash
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p hyperd-server -- --version
```

Example YAML configurations live in [`examples/connections.yaml`](examples/connections.yaml) and [`examples/db_configs/example_db.yaml`](examples/db_configs/example_db.yaml).

## Roadmap & Plans

- [Rust + DataFusion Architecture & Rewrite Plan](docs/plans/rust-datafusion-architecture.md) — Full workspace design, governance invariants, MCP contract, lakehouse integration, and Phases 0–5 delivery plan.
- [Parquet & Open Table Format Support Plan](docs/plans/parquet-and-opentable.md) — Earlier Python-era lakehouse plan superseded by and folded into Phases 3–4 of the Rust + DataFusion plan.

## License

Licensed under **GPL-3.0-or-later** — see [`LICENSE`](LICENSE).
