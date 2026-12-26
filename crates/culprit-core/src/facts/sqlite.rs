//! SQLite native facts (`SqliteFact`).

use crate::SnapshotDraft as Snapshot;
use crate::facts::singleton::snapshot_field;
use culprit_sqlite_knowledge::evidence::SqliteFact;
use culprit_sqlite_knowledge::{file::SqliteFileHealth, foreign_keys::BrokenForeignKeys};

pub(crate) mod selected;

snapshot_field!(Sqlite, SqliteFact::FileHealth(SqliteFileHealth) => file_health,
    set set_file_health(SqliteFileHealth)
);

snapshot_field!(Sqlite, SqliteFact::BrokenForeignKeys(BrokenForeignKeys) => broken_foreign_keys,
    set set_broken_foreign_keys(BrokenForeignKeys)
);
