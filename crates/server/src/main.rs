//! `hyperd` CLI and MCP gateway binary.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use hyperd_connectors::ExtensionRegistry;
use hyperd_core::auth::{JwtAuthenticator, UserContext};
use hyperd_core::config::ConfigLoader;
use hyperd_server::{HttpServerState, HyperdMcpServer, UnifiedRegistry, build_router};
use rmcp::ServiceExt;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "hyperd",
    version,
    about = "Single governed MCP endpoint powered by Apache DataFusion"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the hyperd MCP server over Streamable HTTP or stdio.
    Serve {
        /// Transport mode: `http` (Streamable HTTP + JWT) or `stdio` (local).
        #[arg(long, value_enum, default_value_t = Transport::Http)]
        transport: Transport,

        /// Path to connections.yaml configuration file.
        #[arg(long, short, default_value = "connections.yaml")]
        config: PathBuf,

        /// Bind address for Streamable HTTP transport.
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: SocketAddr,

        /// HS256 JWT signing secret (prefer passing via HYPERD_JWT_SECRET env var).
        #[arg(long, env = "HYPERD_JWT_SECRET")]
        jwt_secret: Option<String>,

        /// Caller user_id for stdio transport (or supply --stdio-token).
        #[arg(long, env = "HYPERD_STDIO_USER_ID")]
        stdio_user_id: Option<String>,

        /// Caller tenant_id for stdio transport.
        #[arg(long, env = "HYPERD_STDIO_TENANT_ID")]
        stdio_tenant_id: Option<String>,

        /// Comma-separated caller roles for stdio transport.
        #[arg(long, env = "HYPERD_STDIO_ROLES", default_value = "viewer")]
        stdio_roles: String,

        /// Optional JWT bearer token for stdio transport (decoded using --jwt-secret).
        #[arg(long, env = "HYPERD_STDIO_TOKEN")]
        stdio_token: Option<String>,

        /// Log output format (`pretty` or `json` for structured production audit logs).
        #[arg(long, value_enum, env = "HYPERD_LOG_FORMAT", default_value_t = LogFormat::Pretty)]
        log_format: LogFormat,

        /// Opt-in extensions to activate at launch (e.g. `--enable lakehouse`).
        /// Can be specified multiple times or comma-delimited via HYPERD_EXTENSIONS.
        #[arg(long = "enable", env = "HYPERD_EXTENSIONS", value_delimiter = ',')]
        enable: Vec<String>,

        /// Role required to access `/admin/*` live configuration endpoints.
        #[arg(long, env = "HYPERD_ADMIN_ROLE", default_value = "admin")]
        admin_role: String,
    },

    /// Validate connections.yaml, ${VAR} expansion, db_config merging, and source IDs.
    Validate {
        /// Path to connections.yaml configuration file.
        #[arg(long, short, default_value = "connections.yaml")]
        config: PathBuf,
    },

    /// Load configuration, probe configured sources, and print readiness status.
    Doctor {
        /// Path to connections.yaml configuration file.
        #[arg(long, short, default_value = "connections.yaml")]
        config: PathBuf,

        /// Opt-in extensions to activate (e.g. `--enable lakehouse`).
        #[arg(long = "enable", env = "HYPERD_EXTENSIONS", value_delimiter = ',')]
        enable: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Transport {
    Http,
    Stdio,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LogFormat {
    Pretty,
    Json,
}

fn init_tracing(to_stderr: bool, format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match (to_stderr, format) {
        (true, LogFormat::Json) => {
            let _ = tracing_subscriber::fmt()
                .json()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .try_init();
        }
        (false, LogFormat::Json) => {
            let _ = tracing_subscriber::fmt()
                .json()
                .with_env_filter(filter)
                .try_init();
        }
        (true, LogFormat::Pretty) => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .try_init();
        }
        (false, LogFormat::Pretty) => {
            let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Validate { config } => {
            let loaded = ConfigLoader::new(&config)
                .load()
                .with_context(|| format!("Validation failed for '{}'", config.display()))?;
            println!(
                "OK: validated {} source(s) from '{}'",
                loaded.sources.len(),
                config.display()
            );
            Ok(())
        }
        Command::Doctor { config, enable } => {
            init_tracing(true, LogFormat::Pretty);
            let loaded = ConfigLoader::new(&config)
                .load()
                .with_context(|| format!("Failed to load '{}'", config.display()))?;
            let extensions = build_extensions(&loaded.extensions, &enable)?;
            let registry = UnifiedRegistry::new(loaded).with_extensions(extensions);
            registry.startup().await;
            let statuses = registry.get_sources_status();
            println!(
                "{}",
                serde_json::to_string_pretty(&statuses).context("serialize status")?
            );
            registry.shutdown().await;
            Ok(())
        }
        Command::Serve {
            transport,
            config,
            bind,
            jwt_secret,
            stdio_user_id,
            stdio_tenant_id,
            stdio_roles,
            stdio_token,
            log_format,
            enable,
            admin_role,
        } => {
            init_tracing(matches!(transport, Transport::Stdio), log_format);
            let loaded = ConfigLoader::new(&config)
                .load()
                .with_context(|| format!("Failed to load '{}'", config.display()))?;
            let extensions = build_extensions(&loaded.extensions, &enable)?;
            let enabled_exts = extensions.enabled_names();
            let registry = Arc::new(UnifiedRegistry::new(loaded).with_extensions(extensions));
            registry.startup().await;
            if !enabled_exts.is_empty() {
                info!(extensions = ?enabled_exts, "activated extensions");
            }

            match transport {
                Transport::Http => {
                    let secret = jwt_secret.context(
                        "HTTP transport requires --jwt-secret or HYPERD_JWT_SECRET (>= 32 bytes)",
                    )?;
                    let authenticator = Arc::new(
                        JwtAuthenticator::hs256(secret.as_bytes())
                            .context("Invalid JWT authenticator configuration")?,
                    );
                    let cancel = CancellationToken::new();
                    let router = build_router(
                        HttpServerState::new(Arc::clone(&registry), authenticator)
                            .with_admin_role(admin_role)
                            .with_config_path(config),
                        cancel.clone(),
                    );

                    let listener = TcpListener::bind(bind)
                        .await
                        .with_context(|| format!("Failed to bind {bind}"))?;
                    info!(%bind, "hyperd Streamable HTTP MCP server listening on /mcp");

                    axum::serve(listener, router)
                        .with_graceful_shutdown(async move {
                            if let Err(err) = tokio::signal::ctrl_c().await {
                                warn!(error = %err, "ctrl_c listener failed");
                            }
                            cancel.cancel();
                        })
                        .await
                        .context("HTTP server error")?;
                }
                Transport::Stdio => {
                    let user = resolve_stdio_user(
                        stdio_token.as_deref(),
                        jwt_secret.as_deref(),
                        stdio_user_id,
                        stdio_tenant_id,
                        &stdio_roles,
                    )?;
                    let server = HyperdMcpServer::new_stdio(Arc::clone(&registry), user);
                    let running = server
                        .serve(rmcp::transport::stdio())
                        .await
                        .context("Failed to start stdio MCP server")?;
                    running.waiting().await.context("stdio MCP server error")?;
                }
            }

            registry.shutdown().await;
            Ok(())
        }
    }
}

fn build_extensions(config_exts: &[String], cli_exts: &[String]) -> Result<ExtensionRegistry> {
    let mut reg = ExtensionRegistry::new();
    for name in config_exts.iter().chain(cli_exts.iter()) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            continue;
        }
        reg.enable_by_name(trimmed)
            .with_context(|| format!("Failed to activate extension '{trimmed}'"))?;
    }
    Ok(reg)
}

fn resolve_stdio_user(
    token: Option<&str>,
    jwt_secret: Option<&str>,
    user_id: Option<String>,
    tenant_id: Option<String>,
    roles_csv: &str,
) -> Result<UserContext> {
    if let Some(tok) = token {
        let secret =
            jwt_secret.context("--stdio-token requires --jwt-secret or HYPERD_JWT_SECRET")?;
        let auth = JwtAuthenticator::hs256(secret.as_bytes())
            .context("Invalid JWT authenticator configuration")?;
        return auth.decode(tok).context("Failed to decode --stdio-token");
    }

    let Some(uid) = user_id.filter(|s| !s.trim().is_empty()) else {
        bail!(
            "stdio transport fails closed without identity: provide --stdio-user-id / --stdio-tenant-id or --stdio-token"
        );
    };
    let Some(tid) = tenant_id.filter(|s| !s.trim().is_empty()) else {
        bail!("stdio transport requires --stdio-tenant-id / HYPERD_STDIO_TENANT_ID");
    };
    let roles: Vec<String> = roles_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    Ok(UserContext::new(uid, tid, roles, BTreeMap::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_validate_and_serve_flags() {
        let cli = Cli::try_parse_from([
            "hyperd",
            "validate",
            "--config",
            "examples/connections.yaml",
        ])
        .expect("parse validate");
        assert!(matches!(cli.command, Command::Validate { .. }));

        let cli = Cli::try_parse_from([
            "hyperd",
            "serve",
            "--transport",
            "stdio",
            "--config",
            "examples/connections.yaml",
            "--enable",
            "lakehouse",
        ])
        .expect("parse serve");
        assert!(matches!(
            cli.command,
            Command::Serve {
                transport: Transport::Stdio,
                ref enable,
                ..
            } if enable == &vec!["lakehouse".to_owned()]
        ));
        assert_eq!(hyperd_core::CRATE_NAME, "hyperd-core");
    }

    #[test]
    fn stdio_user_fails_closed_when_identity_missing() {
        assert!(resolve_stdio_user(None, None, None, None, "viewer").is_err());
        let user = resolve_stdio_user(
            None,
            None,
            Some("alice".to_owned()),
            Some("acme".to_owned()),
            "admin, viewer",
        )
        .expect("valid stdio user");
        assert_eq!(user.user_id(), "alice");
        assert_eq!(user.tenant_id(), "acme");
        assert_eq!(user.roles(), &["admin".to_owned(), "viewer".to_owned()]);
    }
}
