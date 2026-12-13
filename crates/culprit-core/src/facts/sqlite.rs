//! SQLite native facts (`SqliteFact`).

use crate::facts::EngineFact;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot, source_id};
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
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(_)))));
    if let Some(value) = value {
        snapshot.observations.push(Observation::database(
            source_id::WAL_FILE,
            ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(Box::new(value)))),
        ));
    }
}
