//! SQLite native facts (`SqliteFact`).

use crate::facts::EngineFact;
use crate::operations::SqliteFileHealth;
use crate::{Observation, ObservationBody, Snapshot, source_id};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Closed catalog of SQLite facts.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum SqliteFact {
    FileHealth(SqliteFileHealth),
}

impl SqliteFact {
    pub(crate) fn is_valid_sample(&self) -> bool {
        false
    }

    pub(crate) fn matches_sample_key(&self, _key: &str) -> bool {
        false
    }

    pub(crate) fn matches_sample_source(&self, _source: &str) -> bool {
        false
    }
}

pub fn file_health(snapshot: &Snapshot) -> Option<&SqliteFileHealth> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(h))) => Some(h),
        _ => None,
    })
}

pub fn file_health_mut(snapshot: &mut Snapshot) -> Option<&mut SqliteFileHealth> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(h))) => Some(h),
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
            ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(value))),
        ));
    }
}
