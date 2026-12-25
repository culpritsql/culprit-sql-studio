//! What a saved capture of PostgreSQL says about a database, for a scan that runs without a server.

use crate::{
    facts::PostgresFact,
    maintenance::FreezeAge,
    reads::native::replication::project,
    replication::concerns_database,
    retention::{RetentionSnapshot, cleanup::RetentionRow},
    scan::pressure::{ScanPressure, project_cleanup},
    scan_sources::MULTIXACTS,
};
use culprit_model::{
    Error, Result, SourceOutcome, StateSourceCoverage, coverage::read_outcome, derived_diagnosis::EvidenceUse,
    error_detail::DeliveryProblem, locate_error, native_counters::counter_number, resources::Replica,
};
use culprit_postgres_portable::capture::PostgresDataset;
use culprit_protocol::{
    DatasetFields::*,
    captured_snapshot::OperationalSource,
    saved_scan::{
        CopyFact, OwnParts, SavedCapture, SavedRow, SavedScans, SavedSource, ScanAnswer, ScanParts, ScanRead,
        ScanSources, ScanUse,
    },
};
use std::convert::Infallible;

const DATABASE_AGE: &str = "pg_database";
const MULTIXACT_AGE: &str = "mxid_age";
const MULTIXACT_FREEZE_MAX_AGE: &str = "autovacuum_multixact_freeze_max_age";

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
}

fn copy<Own>(fact: CopyFact<'_, Own>) -> Option<Replica> {
    let CopyFact::Counted(row) = fact else { return None };
    project(row).filter(|_| concerns_database(row))
}

/// The age of the oldest MultiXact, and the connections since the last reset.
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
    let read = sources.iter().find(|read| read.source == DATABASE_AGE);
    let outcome = read.map(|read| freeze_outcome(read, usize::from(age.is_some()), capture.complete)).transpose()?;
    let mut parts = ScanParts::new(ScanSources::Explained(outcome.into_iter().collect()));
    parts.counts_connections = true;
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

/// A live scan reads the ages of the database and of its tables under one name. The age of the database is the highest.
fn freeze_outcome(read: &StateSourceCoverage, rows: usize, complete: bool) -> Result<SourceOutcome> {
    read_outcome(&StateSourceCoverage { source: MULTIXACTS.name.into(), ..read.clone() }, rows, complete)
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
