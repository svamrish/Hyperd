use std::fs;

use hyperd_core::config::{ScanLimitsConfig, StorageConfig};
use hyperd_engine::storage::{ConfinedObjectStore, StorageError};
use tempfile::TempDir;

fn make_storage_config(root: &std::path::Path, prefixes: Vec<&str>) -> StorageConfig {
    StorageConfig {
        root_uri: root.to_string_lossy().into_owned(),
        region: None,
        endpoint: None,
        access_key_id: None,
        secret_access_key: None,
        allowed_prefixes: prefixes.into_iter().map(ToOwned::to_owned).collect(),
        allow_anonymous: false,
    }
}

#[tokio::test]
async fn confined_store_lists_reads_and_blocks_traversal_and_prefix_escapes() {
    let dir = TempDir::new().expect("tempdir");
    fs::create_dir_all(dir.path().join("public")).unwrap();
    fs::create_dir_all(dir.path().join("private")).unwrap();
    fs::write(dir.path().join("public/report.csv"), "a,b\n1,2\n").unwrap();
    fs::write(dir.path().join("private/secrets.txt"), "top-secret").unwrap();

    let cfg = make_storage_config(dir.path(), vec!["public/"]);
    let store = ConfinedObjectStore::from_config(&cfg, None).expect("store");

    let listed = store.list_files(None).await.expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].path, "public/report.csv");

    let bytes = store
        .read_bytes("public/report.csv", None)
        .await
        .expect("read");
    assert_eq!(bytes, b"a,b\n1,2\n");

    // Prefix escape blocked
    assert!(matches!(
        store.read_bytes("private/secrets.txt", None).await,
        Err(StorageError::OutsideAllowedPrefix(_))
    ));

    // Path traversal & absolute paths blocked
    for bad in [
        "../outside.txt",
        "public/../../etc/passwd",
        "/etc/passwd",
        "C:/Windows/win.ini",
    ] {
        assert!(
            matches!(
                store.read_bytes(bad, None).await,
                Err(StorageError::PathTraversal(_))
            ),
            "expected PathTraversal for: {bad}"
        );
    }
}

#[tokio::test]
async fn confined_store_enforces_scan_limits() {
    let dir = TempDir::new().expect("tempdir");
    fs::write(dir.path().join("a.txt"), "12345").unwrap();
    fs::write(dir.path().join("b.txt"), "1234567890").unwrap();

    let cfg = make_storage_config(dir.path(), vec![]);
    let limits = ScanLimitsConfig {
        max_files_per_scan: Some(1),
        max_bytes_scanned: Some(6),
        ..ScanLimitsConfig::default()
    };
    let store = ConfinedObjectStore::from_config(&cfg, Some(limits)).expect("store");

    assert!(matches!(
        store.list_files(None).await,
        Err(StorageError::ScanLimitExceeded(_))
    ));
    assert_eq!(store.read_bytes("a.txt", None).await.expect("a"), b"12345");
    assert!(matches!(
        store.read_bytes("b.txt", None).await,
        Err(StorageError::ScanLimitExceeded(_))
    ));
}
