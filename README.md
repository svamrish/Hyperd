# hyperd

**hyperd** is a **single, governed Model Context Protocol (MCP) endpoint** written in **Rust** and powered by **Apache DataFusion**. It is designed to unify heterogeneous enterprise data sources—relational databases, REST/HTTP APIs, network file shares, local filesystems, and open lakehouse tables—behind one policy-enforced binary supporting both **Streamable HTTP** (multi-tenant JWT) and **`stdio`** transports.

> **Status:** Phases 0–4 are complete: 4-crate Cargo workspace, `hyperd-core` (auth, config, policy), `hyperd-engine` (Apache DataFusion + `GovernedTableProvider` + `ConfinedObjectStore` with optional S3/GCS/Azure), `hyperd-connectors` (files/mounted shares, Hive-partitioned Parquet, Delta Lake, Apache Iceberg, REST, SQLite/PostgreSQL, upstream MCP federation), and `hyperd-server` (`UnifiedRegistry` with snapshot-aware caching & federation, `rmcp` Streamable HTTP + `stdio`, `hyperd` CLI). Production hardening (secret scrubbing, JSON audit/OTel, Docker packaging) follows in Phase 5 (see [architecture plan](docs/plans/rust-datafusion-architecture.md)).  
> **Legacy Python Library:** The previous Python implementation (`hyperd`) is archived on the [`legacy-python`](https://github.com/svamrish/hyperd/tree/legacy-python) branch.

## Workspace Architecture

All workspace crates use the `hyperd-*` prefix and the CLI binary is named `hyperd` to avoid collisions with Rust's `hyper` HTTP crate and the Hyper terminal. Crate folders use short names (`crates/core`, …) while package names keep the `hyperd-*` prefix.

| Crate | Purpose | Planned Phase |
| :--- | :--- | :--- |
| [`hyperd-core`](crates/core) | `auth` (immutable `UserContext`, JWT verification), `config` (YAML models, `${VAR}` expansion, `db_config` merging), and `policy` (hierarchical RBAC, static schema projection, `sqlparser-rs` AST SQL guardrails, row/column policies) | Phase 1 (✅ complete) |
| [`hyperd-engine`](crates/engine) | Hardened per-request DataFusion `SessionContext`, `GovernedTableProvider` (projection, fail-closed RLS `1=0`, masking), bounded Arrow-to-JSON, and `storage` (`ConfinedObjectStore` over `object_store`) | Phases 2–3 (✅ complete) |
| [`hyperd-connectors`](crates/connectors) | `SourceConnector` trait, `FileShareConnector` (incl. Hive Parquet), `DeltaLakeConnector`, `IcebergConnector`, `RestConnector`, `SqlConnector` (SQLite/Postgres), `McpUpstreamConnector`, `MemoryConnector` | Phases 3–4 (✅ complete) |
| [`hyperd-server`](crates/server) | `registry` (`UnifiedRegistry` probing, health, catalog projection, federation, `moka` TTL/snapshot caching), `hyperd` CLI (`serve`, `validate`, `doctor`), and `rmcp` MCP server (Streamable HTTP + `stdio`) | Phase 2 (✅ complete) |

## Data Sources

| Source Type | Connectors / Scope | Status |
| :--- | :--- | :--- |
| **Local Filesystems & Mounted File Shares** | `FileShareConnector` (`files`/`filesystem`/`share`/`parquet`: Parquet, CSV, JSON/NDJSON + `list_files`/`read_file`) via `ConfinedObjectStore` | ✅ Supported (Phase 3) |
| **REST / HTTP APIs** | `RestConnector` (`rest`: `reqwest` -> Arrow/DataFusion RLS & masking) | ✅ Supported (Phase 3) |
| **Relational Databases** | `SqlConnector` (`sqlx`: SQLite & PostgreSQL; MySQL/MSSQL planned) | ✅ SQLite & PostgreSQL (Phase 3) |
| **Upstream MCP Servers** | `McpUpstreamConnector` (`rmcp` client over `stdio` and Streamable HTTP) | ✅ Supported (Phase 3) |
| **Cloud Parquet & Open Table Formats** | Cloud `object_store` (`cloud-s3`, `cloud-gcs`, `cloud-azure`), Hive-partitioned Parquet, `DeltaLakeConnector` (`_delta_log`), and `IcebergConnector` (`metadata/*.metadata.json`) with role-gated time travel & snapshot-aware caching | ✅ Supported (Phase 4) |

## Using `hyperd-core`

```rust
use hyperd_core::auth::JwtAuthenticator;
use hyperd_core::config::ConfigLoader;
use hyperd_core::policy::validate_sql_for_user;

let auth = JwtAuthenticator::hs256(b"replace-with-a-32-byte-or-longer-secret")?;
let user = auth.decode(bearer_token)?;

let config = ConfigLoader::new("examples/connections.yaml").load()?;
let source = &config.sources[0];

validate_sql_for_user("SELECT order_id, region FROM public.sales_summary", source, &user)?;
```

## Development

Requires Rust `1.95+` (edition `2024`; see [`rust-toolchain.toml`](rust-toolchain.toml)):

```bash
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p hyperd-server -- --version
PG_PASSWORD=example cargo run -p hyperd-server -- validate --config examples/connections.yaml
```

Example YAML configurations live in [`examples/connections.yaml`](examples/connections.yaml) and [`examples/db_configs/example_db.yaml`](examples/db_configs/example_db.yaml).

## Roadmap & Plans

- [Rust + DataFusion Architecture & Rewrite Plan](docs/plans/rust-datafusion-architecture.md) — Full workspace design, governance invariants, MCP contract, lakehouse integration, and Phases 0–5 delivery plan.
- [Parquet & Open Table Format Support Plan](docs/plans/parquet-and-opentable.md) — Earlier Python-era lakehouse plan superseded by and folded into Phases 3–4 of the Rust + DataFusion plan.

## License

Licensed under **GPL-3.0-or-later** — see [`LICENSE`](LICENSE).
