//! Export this engine's public declarations without recursively taking ownership of their dependencies.
#[ts_rs::writer]
use culprit_protocol::declared_reads::test_support::contracts;

#[ts_rs::writer]
#[test]
fn export_engine_declarations() {
    use ts_rs::{Config, TS, TypeVisitor};

    let Some(directory) = std::env::var_os("CULPRIT_SQLITE_KNOWLEDGE_EXPORT_DIR") else { return };
    let config = Config::from_env().with_out_dir(&directory);
    crate::reads::SqliteDataset::export(&config).unwrap();
    crate::evidence::SqliteFact::export(&config).unwrap();
    crate::file::SqliteFileHealth::export(&config).unwrap();
    crate::foreign_keys::BrokenForeignKeys::export(&config).unwrap();
    crate::foreign_keys::BrokenForeignKey::export(&config).unwrap();

    #[allow(unused_mut, reason = "The table can have no dataset of SQLite's own")]
    let mut rows = contracts::Export::of(env!("CARGO_CRATE_NAME"), &config);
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

#[ts_rs::writer]
#[test]
fn a_row_declares_every_place_that_can_hold_a_text_of_the_customer() {
    macro_rules! says_what_it_masks {
        (
            rest { $($rest:tt)* }
            shared { $($shared:ident = $shared_read:ty;)* }
            own { $($dataset:ident = $read:ty => $fact:ident($row:ty);)* }
        ) => {
            // Nothing masks a text in the form that every engine has.
            $(contracts::holds_no_text::<<$shared_read as crate::reads::FileRead>::Row>();)*
            // No row of a file has a request.
            $(contracts::says_what_it_masks::<$row, ()>();)*
        };
    }
    crate::reads::every_read! { says_what_it_masks }
}
