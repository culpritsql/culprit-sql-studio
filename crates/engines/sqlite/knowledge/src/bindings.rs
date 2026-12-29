//! Export this engine's public declarations without recursively taking ownership of their dependencies.

#[ts_rs::writer]
#[test]
fn export_engine_declarations() {
    use ts_rs::{Config, TS};

    let Some(directory) = std::env::var_os("CULPRIT_SQLITE_KNOWLEDGE_EXPORT_DIR") else { return };
    let config = Config::from_env().with_out_dir(directory);
    crate::evidence::SqliteFact::export(&config).unwrap();
    crate::file::SqliteFileHealth::export(&config).unwrap();
    crate::foreign_keys::BrokenForeignKeys::export(&config).unwrap();
    crate::foreign_keys::BrokenForeignKey::export(&config).unwrap();
}
