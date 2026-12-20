//! Configuration models, `${VAR}` expansion, and `db_config` YAML loading.

mod env;
mod loader;
mod models;
mod secret;
mod store;

pub use env::expand_env_vars;
pub use loader::{ConfigError, ConfigLoader};
pub use models::{
    CatalogConfig, ColumnConfig, ConnectionsFile, DbConfig, DbObjectConfig, ScanLimitsConfig,
    SourceConfig, SqlDialect, StorageConfig, TableLocationConfig, TablePolicy,
};
pub use secret::{Secret, scrub_secrets};
pub use store::{ConfigSnapshot, ConfigStore};
