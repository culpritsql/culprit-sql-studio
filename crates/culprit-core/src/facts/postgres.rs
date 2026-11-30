//! PostgreSQL and TimescaleDB native facts (`PostgresFact`).

use crate::facts::EngineFact;
use crate::operations::FreezeAge;
use crate::telemetry::*;
use crate::{MeasurementScope, Observation, ObservationBody, Snapshot, source_id};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Closed catalog of PostgreSQL and TimescaleDB facts across live scans, captures, and warehouse storage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum PostgresFact {
    SettingsRead(Box<PostgresSettingsRead>),
    MultixactFreezeAge(FreezeAge),
    TimescaleJobs { snapshot: Box<TimescaleJobsSnapshot>, read_complete: bool },
    LogFailures(Box<PostgresLogFailuresSnapshot>),
    MaintenanceProgressRead(Box<MaintenanceProgressSnapshot>),
    PostgresTransactionMetadata(Box<PostgresTransactionMetadata>),
    PostgresLog(Box<PostgresLogFailureObservation>),
    TimescaleJobState(Box<TimescaleJobState>),
    TimescaleJobRun(Box<TimescaleJobRun>),
    TimescaleContinuousAggregate(Box<TimescaleContinuousAggregate>),
    TimescaleJobsScope { metadata: Box<TimescaleJobsMetadata> },
}

impl PostgresFact {
    pub(crate) fn is_valid_sample(&self) -> bool {
        match self {
            Self::PostgresTransactionMetadata(obs) => obs.is_valid(),
            Self::PostgresLog(obs) => obs.is_valid(),
            Self::TimescaleJobState(point) => point.is_valid(),
            Self::TimescaleJobRun(point) => point.is_valid(),
            Self::TimescaleContinuousAggregate(point) => point.is_valid(),
            _ => false,
        }
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        let expected = match self {
            Self::PostgresTransactionMetadata(obs) => obs.key(),
            Self::PostgresLog(obs) => obs.key(),
            Self::TimescaleJobState(point) => point.key(),
            Self::TimescaleJobRun(point) => point.key(),
            Self::TimescaleContinuousAggregate(point) => point.key(),
            _ => return false,
        };
        expected.is_ok_and(|expected| expected == key)
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::PostgresTransactionMetadata(_) => source == POSTGRES_TRANSACTION_METADATA_SOURCE,
            Self::PostgresLog(_) => true,
            Self::TimescaleJobState(_) => source == TIMESCALE_JOBS_SOURCE,
            Self::TimescaleJobRun(_) => source == TIMESCALE_JOB_RUNS_SOURCE,
            Self::TimescaleContinuousAggregate(_) => source == TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
            _ => false,
        }
    }

    pub(crate) fn redact_sample(&mut self, engine: crate::Engine) {
        match self {
            Self::PostgresLog(obs) => obs.redact(),
            Self::PostgresTransactionMetadata(obs) => obs.redact(engine),
            _ => {}
        }
    }

    pub(crate) fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
        match self {
            Self::PostgresTransactionMetadata(value) => value
                .caches
                .iter()
                .enumerate()
                .map(|(index, cache)| DefinitionReference {
                    kind: DefinitionContentKind::Sql,
                    pointer: format!("{prefix}/caches/{index}/actor/statement").into(),
                    payload: &cache.actor.statement,
                })
                .collect(),
            Self::PostgresLog(value) => vec![DefinitionReference {
                kind: DefinitionContentKind::Sql,
                pointer: format!("{prefix}/statement").into(),
                payload: &value.statement,
            }],
            _ => Vec::new(),
        }
    }
}

fn set_singleton(
    snapshot: &mut Snapshot,
    source: &str,
    scope: MeasurementScope,
    matches_variant: impl Fn(&PostgresFact) -> bool,
    fact: Option<PostgresFact>,
) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Postgres(f)) if matches_variant(f)));
    if let Some(fact) = fact {
        snapshot.observations.push(Observation::new(
            source,
            scope,
            ObservationBody::Engine(EngineFact::Postgres(fact)),
        ));
    }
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
    set_singleton(
        snapshot,
        source_id::SETTINGS,
        MeasurementScope::Database,
        |f| matches!(f, PostgresFact::SettingsRead(_)),
        value.map(PostgresFact::SettingsRead),
    );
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

pub fn timescale_jobs(snapshot: &Snapshot) -> Option<(&TimescaleJobsSnapshot, bool)> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobs { snapshot, read_complete })) => {
            Some((snapshot.as_ref(), *read_complete))
        }
        _ => None,
    })
}

pub fn set_timescale_jobs(snapshot: &mut Snapshot, value: Option<(Box<TimescaleJobsSnapshot>, bool)>) {
    set_singleton(
        snapshot,
        TIMESCALE_JOBS_SOURCE,
        MeasurementScope::Database,
        |f| matches!(f, PostgresFact::TimescaleJobs { .. }),
        value.map(|(snapshot, read_complete)| PostgresFact::TimescaleJobs { snapshot, read_complete }),
    );
}

pub fn take_timescale_jobs(snapshot: &mut Snapshot) -> Option<(Box<TimescaleJobsSnapshot>, bool)> {
    let idx = snapshot.observations.iter().position(|obs| {
        matches!(&obs.body, ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobs { .. })))
    })?;
    match snapshot.observations.remove(idx).body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobs { snapshot, read_complete })) => {
            Some((snapshot, read_complete))
        }
        _ => None,
    }
}

pub fn log_failures(snapshot: &Snapshot) -> Option<&PostgresLogFailuresSnapshot> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::LogFailures(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn log_failures_mut(snapshot: &mut Snapshot) -> Option<&mut PostgresLogFailuresSnapshot> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::LogFailures(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_log_failures(snapshot: &mut Snapshot, value: Option<PostgresLogFailuresSnapshot>) {
    let source = value.as_ref().map_or(source_id::NATIVE_FAILURES, |v| v.source.as_str()).to_owned();
    set_singleton(
        snapshot,
        &source,
        MeasurementScope::Server,
        |f| matches!(f, PostgresFact::LogFailures(_)),
        value.map(|v| PostgresFact::LogFailures(Box::new(v))),
    );
}

pub fn maintenance_progress_read(snapshot: &Snapshot) -> Option<&MaintenanceProgressSnapshot> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgressRead(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn maintenance_progress_read_mut(snapshot: &mut Snapshot) -> Option<&mut MaintenanceProgressSnapshot> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgressRead(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_maintenance_progress_read(snapshot: &mut Snapshot, value: Option<MaintenanceProgressSnapshot>) {
    let source = value.as_ref().map_or("maintenance_progress", |v| v.source.as_str()).to_owned();
    set_singleton(
        snapshot,
        &source,
        MeasurementScope::Database,
        |f| matches!(f, PostgresFact::MaintenanceProgressRead(_)),
        value.map(|v| PostgresFact::MaintenanceProgressRead(Box::new(v))),
    );
}
