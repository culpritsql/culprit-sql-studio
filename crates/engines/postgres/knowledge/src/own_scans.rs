//! What a saved capture of PostgreSQL says about a database, for a scan that runs without a server.

use crate::{
    facts::PostgresFact,
    lock_capture::saved_deadlocks,
    maintenance::{Checkpoints, FreezeAge},
    operational::SESSIONS_SOURCE,
    reads::native::replication::project,
    replication::concerns_database,
    retention::{RetentionSnapshot, cleanup::RetentionRow},
    scan::pressure::{ScanPressure, project_cleanup, push_checkpoint_signals},
    scan_sources::{CHECKPOINTS, MULTIXACTS},
};
use culprit_model::{
    Error, Result, Source as DeclaredSource, SourceOutcome, StateSourceCoverage,
    catalog::Setting,
    coverage::{read_outcome, sources::DEADLOCKS},
    derived_diagnosis::EvidenceUse,
    error_detail::DeliveryProblem,
    locate_error,
    native_counters::{MeasurementValue, counter_number},
    resources::Replica,
};
use culprit_postgres_portable::capture::PostgresDataset;
use culprit_protocol::{
    DatasetFields::*,
    captured_snapshot::OperationalSource,
    saved_scan::{
        CopyFact, CountedDeadlocks, OwnParts, SavedCapture, SavedRow, SavedScans, SavedSource, ScanAnswer, ScanParts,
        ScanRead, ScanSources, ScanUse,
    },
};
use std::convert::Infallible;

const DATABASE_AGE: &str = "pg_database";
const LOG_LOCK_WAITS: &str = "log_lock_waits";
const MULTIXACT_AGE: &str = "mxid_age";
const MULTIXACT_FREEZE_MAX_AGE: &str = "autovacuum_multixact_freeze_max_age";

/// Where a version counts its checkpoints. PostgreSQL 17 moved the counts out of the background writer's view, so the
/// newer view comes first.
struct CheckpointCounts {
    source: &'static str,
    timed: &'static str,
    requested: &'static str,
}

const CHECKPOINT_COUNTS: [CheckpointCounts; 2] = [
    CheckpointCounts { source: "pg_stat_checkpointer", timed: "num_timed", requested: "num_requested" },
    CheckpointCounts { source: "pg_stat_bgwriter", timed: "checkpoints_timed", requested: "checkpoints_req" },
];

/// What only a scan of PostgreSQL has a place for.
pub enum PostgresParts {}

impl OwnParts for PostgresParts {
    type Scan = Infallible;
    type Pressure = RetentionSnapshot;
    type Index = Infallible;
}

impl<Observed, Focus, Actor, Original, Conflicts, Replay, Source, Row> SavedScans<Source, Row>
    for PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>
where
    Self: 'static,
    Source: OperationalSource<Row> + 'static,
    Row: SavedRow + RetentionRow + 'static,
{
    type Recorded = PostgresParts;

    fn use_in_scan(source: SavedSource<PostgresDataset>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::Activity => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
            SavedSource::QueryHistory | SavedSource::ResourceHistory | SavedSource::DeadlockHistory => {
                ScanUse::NotCollected
            }
            SavedSource::Snapshot(dataset) => match dataset {
                Operational => ScanUse::Read(ScanRead::Rows(|capture| operational(capture, Self::MultixactFreezeAge))),
                Cleanup => ScanUse::Read(ScanRead::Rows(cleanup)),
                StatementCounters | Settings | Sequences | Tables | Indexes | Columns | Statistics | ForeignKeys
                | CheckConstraints | Triggers | Partitions => ScanUse::Shared,
                StatementDefinitions | Objects => ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures),
                CurrentRequestWork | ReadableSecondaryRecovery | NativeFailures => {
                    ScanUse::EvidenceOnly(EvidenceUse::Incidents)
                }
                Jobs | MaintenanceProgress => ScanUse::EvidenceOnly(EvidenceUse::Report),
                Replication => ScanUse::Read(ScanRead::Copies(copy)),
                RetainedPlans => ScanUse::NotCollected,
                Native(dataset) => match dataset {
                    PostgresDataset::TransactionMetadata => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
                },
            },
        }
    }

    fn use_for_a_server(source: SavedSource<PostgresDataset>) -> Option<ScanAnswer<Self, Source, Row>> {
        matches!(source, SavedSource::Snapshot(Operational)).then_some(ScanUse::Read(ScanRead::Rows(instance)))
    }

    fn supplies(_: SavedSource<PostgresDataset>) -> &'static [DeclaredSource] {
        &[]
    }
}

fn copy<Own>(fact: CopyFact<'_, Own>) -> Option<Replica> {
    let CopyFact::Counted(row) = fact else { return None };
    project(row).filter(|_| concerns_database(row))
}

/// The age of the oldest MultiXact, and the connections and deadlocks since the last reset.
fn operational<Own, Source: OperationalSource<Row>, Row: SavedRow>(
    capture: &SavedCapture<'_, Own, Source, Row>,
    fact: fn(FreezeAge) -> Own,
) -> Result<ScanParts<Own, PostgresParts>> {
    let sources = coverage(capture)?;
    let mut ages = capture.counters_of(DATABASE_AGE);
    let (age, more) = (ages.next(), ages.next().is_some());
    if more {
        return Err(locate_error!(invalid()));
    }
    let read_at = &capture.source.operational_header().ok_or_else(|| locate_error!(invalid()))?.observed_until;
    let log_waits = Setting::named(capture.settings, LOG_LOCK_WAITS).map(|setting| setting.value.trim() == "on");
    let counted = capture.rows.iter().find_map(|&(row, saved)| {
        let counters = saved.counters().filter(|_| saved.sample().source.as_str() == SESSIONS_SOURCE)?;
        Some(CountedDeadlocks { report: saved_deadlocks(counters, log_waits, read_at)?, row })
    });
    let mut outcomes = Vec::new();
    // A live scan reads the ages of the database and of its tables under one name. The age of the database is the highest.
    for (saved_as, name, rows) in [
        (DATABASE_AGE, MULTIXACTS.name, usize::from(age.is_some())),
        (SESSIONS_SOURCE, DEADLOCKS, usize::from(counted.is_some())),
    ] {
        if let Some(read) = sources.iter().find(|read| read.source == saved_as) {
            outcomes.push(outcome_of(name, read, rows, capture.complete)?);
        }
    }
    let mut parts = ScanParts::new(ScanSources::Explained(outcomes));
    parts.counts_connections = true;
    parts.deadlocks = counted;
    let freeze_age = age.and_then(|age| {
        Some(FreezeAge {
            subject: age.properties.get(crate::connection_outcomes::DATABASE)?.clone(),
            age: counter_number(age, MULTIXACT_AGE)?,
            freeze_max_age: capture.numeric_setting(MULTIXACT_FREEZE_MAX_AGE),
        })
    });
    parts.observed = freeze_age.map(|age| (MULTIXACTS.name, fact(age))).into_iter().collect();
    Ok(parts)
}

/// The state of a scan's source that this capture read under another name.
fn outcome_of(source: &str, read: &StateSourceCoverage, rows: usize, complete: bool) -> Result<SourceOutcome> {
    read_outcome(&StateSourceCoverage { source: source.into(), ..read.clone() }, rows, complete)
}

/// The checkpoints since the counters were reset. No check asks for the other counters of a server yet.
fn instance<Own, Source: OperationalSource<Row>, Row: SavedRow>(
    capture: &SavedCapture<'_, Own, Source, Row>,
) -> Result<ScanParts<Own, PostgresParts>> {
    let sources = coverage(capture)?;
    let read = CHECKPOINT_COUNTS
        .iter()
        .find_map(|counts| Some((counts, sources.iter().find(|read| read.source == counts.source)?)));
    let Some((counts, read)) = read else {
        return Ok(ScanParts::new(ScanSources::Explained(Vec::new())));
    };
    let row = capture.counters_of(counts.source).next();
    let count = |key| match row?.counters.iter().find(|counter| counter.key == key)?.value {
        MeasurementValue::Integer(count) => Some(count),
        MeasurementValue::Real(_) => None,
    };
    let mut pressure = ScanPressure::default();
    push_checkpoint_signals(
        &Checkpoints { timed: count(counts.timed), requested: count(counts.requested) },
        &mut pressure,
    );
    let outcome = outcome_of(CHECKPOINTS.name, read, usize::from(row.is_some()), capture.complete)?;
    let mut parts = ScanParts::new(ScanSources::Explained(vec![outcome]));
    parts.pressure = Some(pressure.base).filter(|pressure| !pressure.signals.is_empty());
    Ok(parts)
}

fn cleanup<Own, Source: OperationalSource<Row>, Row: RetentionRow>(
    capture: &SavedCapture<'_, Own, Source, Row>,
) -> Result<ScanParts<Own, PostgresParts>> {
    let mut parts = ScanParts::new(ScanSources::AsRead);
    let rows = capture.rows().map(RetentionRow::retention_row);
    let Some(retention) = RetentionSnapshot::from_rows(coverage(capture)?, rows, capture.complete)? else {
        return Ok(parts);
    };
    let mut pressure = ScanPressure::default();
    project_cleanup(&mut pressure, retention);
    parts.pressure = Some(pressure.base);
    parts.own_pressure = pressure.native.retention;
    Ok(parts)
}

fn coverage<'a, Own, Source: OperationalSource<Row>, Row>(
    capture: &SavedCapture<'a, Own, Source, Row>,
) -> Result<&'a [StateSourceCoverage]> {
    Ok(&capture.source.operational_header().ok_or_else(|| locate_error!(invalid()))?.sources)
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
