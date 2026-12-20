use std::collections::HashMap;
use std::path::PathBuf;

use hyperd_core::config::ConfigLoader;

#[test]
fn loads_repository_example_connections_yaml() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("examples")
        .join("connections.yaml");

    let env = HashMap::from([("PG_PASSWORD".to_owned(), "x".to_owned())]);
    let loaded = ConfigLoader::new(&path)
        .with_env(env)
        .load()
        .expect("load examples/connections.yaml");

    assert_eq!(loaded.sources.len(), 2);

    let analytics = &loaded.sources[0];
    assert_eq!(analytics.id, "analytics_db");
    assert_eq!(analytics.source_type, "mcp_stdio");
    let schema = analytics.db_schema.as_ref().expect("merged db_schema");
    assert!(schema.has_static_schema());
    assert_eq!(schema.objects.len(), 2);

    let billing = &loaded.sources[1];
    assert_eq!(billing.id, "billing_api");
    assert_eq!(billing.source_type, "rest");
    assert!(billing.policies.contains_key("fetch"));
}
