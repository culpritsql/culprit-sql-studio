//! PostgreSQL and TimescaleDB native facts (`PostgresFact`, `PostgresOperationalFact`, `PostgresSourceObservation`).

use crate::facts::EngineFact;
use crate::operations::FreezeAge;
use crate::telemetry::*;
use crate::{Observation, ObservationBody, Snapshot, source_id};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// PostgreSQL records carried on [`crate::Snapshot::observations`].
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum PostgresFact {
    SettingsRead(Box<PostgresSettingsRead>),
    MultixactFreezeAge(FreezeAge),
}

pub fn settings_read(snapshot: &Snapshot) -> Option<&PostgresSettingsRead> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::SettingsRead(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn settings_read_mut(snapshot: &mut Snapshot) -> Option<&mut PostgresSettingsRead> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::SettingsRead(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_settings_read(snapshot: &mut Snapshot, value: Option<Box<PostgresSettingsRead>>) {
    snapshot.observations.retain(|obs| {
        !matches!(&obs.body, ObservationBody::Engine(EngineFact::Postgres(PostgresFact::SettingsRead(_))))
    });
    if let Some(value) = value {
        snapshot.observations.push(Observation::database(
            source_id::SETTINGS,
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::SettingsRead(value))),
        ));
    }
}

pub fn multixacts(snapshot: &Snapshot) -> impl Iterator<Item = &FreezeAge> {
    snapshot.observations.iter().filter_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(age))) => Some(age),
        _ => None,
    })
}

pub fn push_multixact(snapshot: &mut Snapshot, age: FreezeAge) {
    snapshot.observations.push(Observation::database(
        source_id::MULTIXACTS,
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(age))),
    ));
}

pub fn set_multixacts(snapshot: &mut Snapshot, ages: Vec<FreezeAge>) {
    snapshot.observations.retain(|obs| {
        !matches!(&obs.body, ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(_))))
    });
    for age in ages {
        push_multixact(snapshot, age);
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum PostgresOperationalFact {
    PostgresTransactionMetadata(Box<PostgresTransactionMetadata>),
    PostgresLog(Box<PostgresLogFailureObservation>),
    TimescaleJobState(Box<TimescaleJobState>),
    TimescaleJobRun(Box<TimescaleJobRun>),
    TimescaleContinuousAggregate(Box<TimescaleContinuousAggregate>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum PostgresSourceObservation {
    Jobs { snapshot: StateSnapshotDescription, metadata: Box<TimescaleJobsMetadata> },
}
