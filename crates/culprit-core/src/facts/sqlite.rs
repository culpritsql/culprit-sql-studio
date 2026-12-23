//! SQLite native facts (`SqliteFact`).

use crate::SnapshotDraft as Snapshot;
use crate::facts::EngineFact;
use crate::facts::singleton::snapshot_field;
use culprit_sqlite_knowledge::file::SqliteFileHealth;

pub mod selected;

use culprit_sqlite_knowledge::evidence::SqliteFact;

impl From<SqliteFact> for EngineFact {
    fn from(fact: SqliteFact) -> Self {
        Self::Sqlite(fact)
    }
}

impl EngineFact {
    pub fn as_file_health(&self) -> Option<&SqliteFileHealth> {
        let Self::Sqlite(fact) = self else { return None };
        Some(fact.file_health())
    }
}

snapshot_field!(Sqlite, SqliteFact::FileHealth(SqliteFileHealth) => file_health,
    edit file_health_mut,
    set set_file_health(SqliteFileHealth)
);
