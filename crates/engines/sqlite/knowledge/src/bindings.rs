//! Export this engine's public declarations without recursively taking ownership of their dependencies.

#[ts_rs::writer]
#[test]
fn export_engine_declarations() {
    use culprit_protocol::declared_reads::test_support::contracts::Export;
    use ts_rs::{Config, TS, TypeVisitor};

    let Some(directory) = std::env::var_os("CULPRIT_SQLITE_KNOWLEDGE_EXPORT_DIR") else { return };
    let config = Config::from_env().with_out_dir(&directory);
    crate::reads::SqliteDataset::export(&config).unwrap();
    crate::evidence::SqliteFact::export(&config).unwrap();
    crate::file::SqliteFileHealth::export(&config).unwrap();
    crate::foreign_keys::BrokenForeignKeys::export(&config).unwrap();
    crate::foreign_keys::BrokenForeignKey::export(&config).unwrap();

    #[allow(unused_mut, reason = "The table can have no dataset of SQLite's own")]
    let mut rows = Export::of(env!("CARGO_CRATE_NAME"), &config);
    macro_rules! visit_rows {
        (
            rest { $($rest:tt)* }
            shared { $($shared:tt)* }
            own { $($dataset:ident = $read:ty => $fact:ident($row:ty);)* }
        ) => { $(rows.visit::<$row>();)* };
    }
    crate::reads::every_read! { visit_rows }
    rows.finish(directory.as_ref());
}
