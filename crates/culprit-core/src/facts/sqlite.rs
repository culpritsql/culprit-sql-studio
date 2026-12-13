//! SQLite native facts (`SqliteFact`).

use crate::facts::EngineFact;
use crate::{ObservationBody, SnapshotDraft as Snapshot};
use culprit_sqlite_knowledge::file::SqliteFileHealth;

pub mod selected;

use culprit_sqlite_knowledge::evidence::SqliteFact;

pub fn file_health(snapshot: &Snapshot) -> Option<&SqliteFileHealth> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(h))) => Some(h.as_ref()),
        _ => None,
    })
}

pub fn file_health_mut(snapshot: &mut Snapshot) -> Option<&mut SqliteFileHealth> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(h))) => Some(h.as_mut()),
        _ => None,
    })
}

pub fn set_file_health(snapshot: &mut Snapshot, value: Option<SqliteFileHealth>) {
    snapshot.replace_singleton(
        |fact| matches!(fact, EngineFact::Sqlite(SqliteFact::FileHealth(_))),
        value.map(|health| SqliteFact::FileHealth(Box::new(health))),
    );
}
