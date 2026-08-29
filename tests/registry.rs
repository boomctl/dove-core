use dove_core::config::Registry;
use dove_core::error::Error;

#[test]
fn legacy_config_migrates_to_default_backend() {
    let dir = std::env::temp_dir().join(format!("dove-reg-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    std::fs::write(
        &path,
        "bucket = \"dove-shares-123\"\nregion = \"us-east-1\"\n",
    )
    .unwrap();
    std::env::set_var("DOVE_CONFIG", &path);
    let reg = Registry::load().unwrap();
    assert_eq!(reg.active, "default");
    let b = reg.active_backend().unwrap();
    assert_eq!(b.name, "default");
    assert_eq!(b.kind, "self-hosted");
    assert_eq!(reg.active_self_hosted().unwrap().bucket, "dove-shares-123");

    // The migration is persisted: the file on disk is now the new format.
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains("active"));
    assert!(saved.contains("backends"));

    std::env::remove_var("DOVE_CONFIG");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn set_active_unknown_backend_is_config_error() {
    let mut reg = Registry {
        active: String::new(),
        backends: vec![],
    };
    let err = reg.set_active("nope").unwrap_err();
    assert!(matches!(err, Error::Config(_)));
}
