use std::collections::HashMap;
use std::fs;

use hyperd_core::config::{ConfigError, ConfigLoader, Secret, expand_env_vars};
use serde_yaml_ng::Value;
use tempfile::TempDir;

#[test]
fn expand_env_vars_nested_and_missing() {
    let raw: Value = serde_yaml_ng::from_str(
        r#"
dsn: "postgres://${USER}:${PASS}@localhost/db"
list:
  - "${USER}"
  - 42
"#,
    )
    .expect("parse yaml");

    let env = HashMap::from([
        ("USER".to_owned(), "alice".to_owned()),
        ("PASS".to_owned(), "secret".to_owned()),
    ]);
    let expanded = expand_env_vars(raw, &|k| env.get(k).cloned()).expect("expand");

    let expected: Value = serde_yaml_ng::from_str(
        r#"
dsn: "postgres://alice:secret@localhost/db"
list:
  - "alice"
  - 42
"#,
    )
    .expect("parse expected");
    assert_eq!(expanded, expected);

    let err = expand_env_vars(Value::String("${MISSING_VAR}".to_owned()), &|_| None)
        .expect_err("missing var must fail");
    assert!(matches!(err, ConfigError::MissingEnvVar(ref v) if v == "MISSING_VAR"));
    assert!(err.to_string().contains("MISSING_VAR"));
}

#[test]
fn yaml_config_loader_with_env_and_db_config_merge() {
    let dir = TempDir::new().expect("tempdir");
    let db_dir = dir.path().join("db_configs");
    fs::create_dir_all(&db_dir).expect("mkdir");

    fs::write(
        db_dir.join("warehouse.yaml"),
        r#"
type: mcp_stdio
command: "npx"
args: ["--dsn=postgres://user:${PG_PASS}@localhost/wh"]
database: warehouse
default_schema: public
allowed_roles: ["admin", "viewer"]
objects:
  - name: sales
    columns:
      - name: id
        type: integer
"#,
    )
    .expect("write db config");

    let cfg_path = dir.path().join("connections.yaml");
    fs::write(
        &cfg_path,
        r#"
sources:
  - id: analytics
    type: rest
    base_url: "https://api.example.com"
    endpoint: "/${ENV_STAGE}/metrics"
    allowed_roles: ["analyst"]
  - id: wh
    name: "Custom Name Override"
    db_config: "db_configs/warehouse.yaml"
    timeout_sec: 45
"#,
    )
    .expect("write connections");

    let env = HashMap::from([
        ("ENV_STAGE".to_owned(), "v1".to_owned()),
        ("PG_PASS".to_owned(), "s3cr3t".to_owned()),
    ]);
    let loaded = ConfigLoader::new(&cfg_path)
        .with_env(env)
        .load()
        .expect("load connections");

    assert_eq!(loaded.sources.len(), 2);
    assert_eq!(loaded.sources[0].id, "analytics");
    assert_eq!(loaded.sources[0].endpoint.as_deref(), Some("/v1/metrics"));

    let wh = &loaded.sources[1];
    assert_eq!(wh.id, "wh");
    assert_eq!(wh.name.as_deref(), Some("Custom Name Override"));
    assert_eq!(wh.source_type, "mcp_stdio");
    assert_eq!(wh.timeout_sec, 45.0);
    assert_eq!(wh.args, vec!["--dsn=postgres://user:s3cr3t@localhost/wh"]);
    let schema = wh.db_schema.as_ref().expect("merged db_schema");
    assert!(schema.has_static_schema());
    assert_eq!(schema.database.as_deref(), Some("warehouse"));
    assert_eq!(schema.objects.len(), 1);
}

#[test]
fn rejects_unknown_fields_and_invalid_source_ids() {
    let dir = TempDir::new().expect("tempdir");

    let unknown_path = dir.path().join("unknown.yaml");
    fs::write(
        &unknown_path,
        r#"
sources:
  - id: a
    type: rest
    bogus_field: 123
"#,
    )
    .expect("write");
    assert!(matches!(
        ConfigLoader::new(&unknown_path).load(),
        Err(ConfigError::Yaml { .. })
    ));

    let dup_path = dir.path().join("dup.yaml");
    fs::write(
        &dup_path,
        r#"
sources:
  - id: same
    type: rest
  - id: same
    type: rest
"#,
    )
    .expect("write");
    assert!(matches!(
        ConfigLoader::new(&dup_path).load(),
        Err(ConfigError::Invalid(_))
    ));

    let sep_path = dir.path().join("sep.yaml");
    fs::write(
        &sep_path,
        r#"
sources:
  - id: bad__id
    type: rest
"#,
    )
    .expect("write");
    assert!(matches!(
        ConfigLoader::new(&sep_path).load(),
        Err(ConfigError::Invalid(_))
    ));
}

#[test]
fn secret_redacts_in_debug_and_display() {
    let s = Secret::new("super-secret-value");
    assert_eq!(format!("{s:?}"), "***REDACTED***");
    assert_eq!(format!("{s}"), "***REDACTED***");
    assert_eq!(s.expose(), "super-secret-value");
}
