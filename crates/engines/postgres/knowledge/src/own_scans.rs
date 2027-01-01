//! What a saved capture of PostgreSQL says about a database, for a scan that runs without a server.

use crate::{
    PostgresCheck,
    facts::{PostgresFact, rows::OwnRow},
    lock_capture::saved_deadlocks,
    maintenance::{Checkpoints, FreezeAge},
    memory,
    operational::{
        ARCHIVER_SOURCE, CONFLICTS_SOURCE, SESSIONS_SOURCE, STATEMENTS_INFO_SOURCE, SUBSCRIPTIONS_SOURCE, Selection,
        sources_of_any_version,
    },
    reads::{Fills, PostgresDataset, Read, native::replication::project},
    replication::{self, concerns_database},
    retention::{self, RetentionCoverage, RetentionSnapshot, cleanup::cleanup_row},
    scan::{
        PostgresAcquisition,
        pressure::{ScanPressure, project_cleanup, push_checkpoint_signals},
    },
    scan_sources::{CHECKPOINTS, FILE_LATENCY, MULTIXACTS, SESSIONS},
};
use culprit_check_kit::{SharedCheck, storage::storage_rows};
use culprit_model::{
    Capability, Error, MeasurementScope, Result, Source as DeclaredSource, SourceOutcome, StateSourceCoverage,
    UtcInstant,
    catalog::Setting,
    coverage::{read_outcome, sources::DEADLOCKS},
    derived_diagnosis::EvidenceUse,
    error_detail::DeliveryProblem,
    locate_error,
    native_counters::{MeasurementValue, counter_number},
    resources::Replica,
};
use culprit_protocol::{
    DatasetFields::{self, *},
    captured_snapshot::OperationalSource,
    declared_reads::{CheckedRows, RowsOfReads},
    saved_scan::{
        CaptureSubject, CopyFact, CountedDeadlocks, ObservedFact, OnlyLive, OwnParts, RowUse, RowsBySource,
        SavedCapture, SavedIndexReads, SavedRow, SavedScans, SavedSource, ScanAnswer, ScanParts, ScanRead, ScanSources,
        ScanUse, rows_by_source,
    },
};
use std::convert::Infallible;

mod files;
use files::{IO_SOURCE, SavedFiles, saved_files};

const DATABASE_AGE: &str = "pg_database";
const LOG_LOCK_WAITS: &str = "log_lock_waits";
const MULTIXACT_AGE: &str = "mxid_age";
const MULTIXACT_FREEZE_MAX_AGE: &str = "autovacuum_multixact_freeze_max_age";

const CLEANUP: RowUse = RowUse::Judged(&[SharedCheck::HeldCleanup.name()]);
const COPIES: RowUse = RowUse::Judged(&[SharedCheck::ReplicaLag.name()]);
const CHECKPOINT: RowUse = RowUse::Judged(&[PostgresCheck::CheckpointPressure.name()]);
/// Each new error between two captures opens an incident, and so does a failed copy of the log. A finding of the same
/// capture would say it twice.
const ERRORS: RowUse = RowUse::EvidenceOnly(EvidenceUse::Incidents);

/// Only the captures with more than one source are here. One source has the answer of its dataset.
const DECIDED: &[(&str, RowUse)] = &[
    (SESSIONS_SOURCE, RowUse::Judged(&[SharedCheck::ConnectionChurn.name(), SharedCheck::Deadlocks.name()])),
    (DATABASE_AGE, RowUse::Judged(&[PostgresCheck::MultixactAge.name()])),
    (CONFLICTS_SOURCE, ERRORS),
    (SUBSCRIPTIONS_SOURCE, ERRORS),
    (ARCHIVER_SOURCE, ERRORS),
    (CHECKPOINT_COUNTS[0].source, CHECKPOINT),
    (CHECKPOINT_COUNTS[1].source, CHECKPOINT),
    (IO_SOURCE, RowUse::Judged(&[SharedCheck::SlowStorage.name()])),
    // The report about commits shows it.
    ("pg_stat_wal", RowUse::EvidenceOnly(EvidenceUse::Report)),
    // The read of the statements asks for the same counter at its own moment, and the coverage of its ranking says how
    // often statements were removed.
    (STATEMENTS_INFO_SOURCE, RowUse::EvidenceOnly(EvidenceUse::OtherCaptures)),
    // The parts of the server's shared memory. It takes them when it starts, so nothing in them grows towards a limit.
    (memory::SOURCE_NAME, RowUse::EvidenceOnly(EvidenceUse::SharedResource)),
    (retention::read::Kind::Session.source(), CLEANUP),
    (retention::read::Kind::Prepared.source(), CLEANUP),
    (RetentionCoverage::SOURCE, CLEANUP),
    // A slot holds back the cleanup, and it is a copy that can be late.
    (
        retention::read::Kind::Slot.source(),
        RowUse::Judged(&[SharedCheck::HeldCleanup.name(), SharedCheck::ReplicaLag.name()]),
    ),
    (replication::PRIMARY, COPIES),
    (replication::STANDBY, COPIES),
];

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

/// PostgreSQL counts its deadlocks beside the sessions of a database.
const COUNTED_DEADLOCKS: DeclaredSource = DeclaredSource { name: DEADLOCKS, ..SESSIONS };

impl PostgresAcquisition {
    /// PostgreSQL saves statement statistics without their plans.
    fn live_requirement(capability: Capability) -> Option<OnlyLive> {
        (capability == Capability::QueryPlans).then_some(OnlyLive::NoSavedPlans)
    }
}

/// What only a scan of PostgreSQL has a place for.
pub enum PostgresParts {}

impl OwnParts for PostgresParts {
    type Scan = Infallible;
    type Index = Infallible;
    type Costs = Infallible;
}

/// What a scan makes of the rows of a read, if it isn't the same for every engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabaseAnalysis {
    /// The ages, the connections and the deadlocks of a database.
    Counters,
    /// The checkpoints and the storage of a server.
    ServerCounters,
    Cleanup,
    Copies,
    /// A check looks at each row as it is, and a scan asks the read itself.
    TheRowItself(CheckedRows),
}

/// What the read of a database says that fills this.
fn of_the_table<Observed, Focus, Actor, Original, Conflicts, Replay, Source, Row>(
    fills: Fills,
) -> ScanAnswer<PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>, Source, Row>
where
    PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>: RowsOfReads + Clone + 'static,
    Source: OperationalSource<Row> + 'static,
    Row: SavedRow + OwnRow + 'static,
{
    Read::that_fills(fills, false).map_or(ScanUse::NotCollected, use_of)
}

fn use_of<Observed, Focus, Actor, Original, Conflicts, Replay, Source, Row>(
    read: Read,
) -> ScanAnswer<PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>, Source, Row>
where
    PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>: RowsOfReads + Clone + 'static,
    Source: OperationalSource<Row> + 'static,
    Row: SavedRow + OwnRow + 'static,
{
    read.read_by().map(|analysis| match analysis {
        DatabaseAnalysis::Counters => ScanRead::Rows(|capture| operational(capture, PostgresFact::MultixactFreezeAge)),
        DatabaseAnalysis::ServerCounters => ScanRead::Rows(instance),
        DatabaseAnalysis::Cleanup => {
            ScanRead::Rows(|capture| cleanup(capture, |read| PostgresFact::RetentionRead(Box::new(read))))
        }
        DatabaseAnalysis::Copies => ScanRead::Copies(copy),
        DatabaseAnalysis::TheRowItself(rows) => ScanRead::themselves(rows),
    })
}

impl<Observed, Focus, Actor, Original, Conflicts, Replay, Source, Row> SavedScans<Source, Row>
    for PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>
where
    Self: RowsOfReads + Clone + 'static,
    Source: OperationalSource<Row> + 'static,
    Row: SavedRow + OwnRow + 'static,
{
    type Recorded = PostgresParts;
    type Catalog = Self;

    fn use_in_scan(source: SavedSource<PostgresDataset>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::Activity => of_the_table(Fills::Activity),
            SavedSource::QueryHistory | SavedSource::ResourceHistory | SavedSource::DeadlockHistory => {
                ScanUse::NotCollected
            }
            // The server's log, which a file brings.
            SavedSource::Snapshot(NativeFailures) => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
            SavedSource::Snapshot(dataset) => of_the_table(Fills::Dataset(dataset)),
        }
    }

    fn use_for_a_server(source: SavedSource<PostgresDataset>) -> Option<ScanAnswer<Self, Source, Row>> {
        let SavedSource::Snapshot(dataset) = source else { return None };
        Read::that_fills(Fills::Dataset(dataset), true).map(use_of)
    }

    fn supplies(source: SavedSource<PostgresDataset>) -> &'static [DeclaredSource] {
        match source {
            SavedSource::Snapshot(Operational) => &[CHECKPOINTS, COUNTED_DEADLOCKS, FILE_LATENCY, MULTIXACTS],
            _ => &[],
        }
    }

    fn only_live(capability: Capability) -> Option<OnlyLive> {
        PostgresAcquisition::live_requirement(capability)
    }

    fn index_reads() -> Option<SavedIndexReads> {
        Some(SavedIndexReads {
            scope: PostgresAcquisition::INDEX_USAGE_SCOPE,
            new_index_has_new_id: true,
            id_names_member: None,
        })
    }

    fn rows(source: SavedSource<PostgresDataset>, subject: CaptureSubject) -> RowsBySource {
        let SavedSource::Snapshot(dataset) = source else { return RowsBySource::new() };
        match (dataset, subject) {
            (Operational, CaptureSubject::OneDatabase) => {
                rows_by_source(sources_of_any_version(Selection::Database), DECIDED)
            }
            (Operational, CaptureSubject::WholeServer) => {
                rows_by_source(sources_of_any_version(Selection::Instance), DECIDED)
            }
            (Cleanup, _) => rows_by_source(retention::read::declared(), DECIDED),
            (Replication, _) => rows_by_source(replication::DECLARED, DECIDED),
            (Native(dataset), _) => rows_by_source(dataset.read().declared().sources.iter().copied(), &[]),
            _ => RowsBySource::new(),
        }
    }

    /// The host sums up its captures with those of the other engines.
    fn shown_as_recorded(
        _: DatasetFields<PostgresDataset>,
        _: &SavedCapture<'_, Self, Source, Row>,
    ) -> Result<Option<Vec<Self>>> {
        Ok(None)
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
    parts.observed = freeze_age
        .map(|age| ObservedFact { source: MULTIXACTS.name, scope: MeasurementScope::Database, fact: fact(age) })
        .into_iter()
        .collect();
    Ok(parts)
}

/// The state of a scan's source that this capture read under another name.
fn outcome_of(source: &str, read: &StateSourceCoverage, rows: usize, complete: bool) -> Result<SourceOutcome> {
    read_outcome(&StateSourceCoverage { source: source.into(), ..read.clone() }, rows, complete)
}

/// The checkpoints since the counters were reset, and how long the server took to read and write.
fn instance<Own, Source: OperationalSource<Row>, Row: SavedRow>(
    capture: &SavedCapture<'_, Own, Source, Row>,
) -> Result<ScanParts<Own, PostgresParts>> {
    let sources = coverage(capture)?;
    let read = CHECKPOINT_COUNTS
        .iter()
        .find_map(|counts| Some((counts, sources.iter().find(|read| read.source == counts.source)?)));
    let mut outcomes = Vec::new();
    let mut pressure = ScanPressure::default();
    if let Some((counts, read)) = read {
        let rows = checkpoints(capture, counts, &mut pressure)?;
        outcomes.push(outcome_of(CHECKPOINTS.name, read, rows, capture.complete)?);
    }
    let mut about = Vec::new();
    if let Some(read) = sources.iter().find(|read| read.source == IO_SOURCE) {
        let SavedFiles { rows, files } = saved_files(capture);
        outcomes.push(outcome_of(FILE_LATENCY.name, read, rows, capture.complete)?);
        about = storage_rows("", files.iter().flat_map(|(rows, file)| rows.iter().map(move |row| (*row, file))));
        pressure.base.keep_files(files.into_iter().map(|(_, file)| file).collect());
    }
    let mut parts = ScanParts::new(ScanSources::Explained(outcomes));
    parts.about = about;
    let read_any = !pressure.base.signals.is_empty() || !pressure.base.files.is_empty();
    parts.pressure = read_any.then_some(pressure.base);
    Ok(parts)
}

/// How many rows there were.
fn checkpoints<Own, Source: OperationalSource<Row>, Row: SavedRow>(
    capture: &SavedCapture<'_, Own, Source, Row>,
    counts: &CheckpointCounts,
    pressure: &mut ScanPressure,
) -> Result<usize> {
    let read = capture.source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
    let row = capture.counters_of(counts.source).next();
    let counter = |key| row?.counters.iter().find(|counter| counter.key == key);
    let count = |key| match counter(key)?.value {
        MeasurementValue::Integer(count) => Some(count),
        MeasurementValue::Real(_) => None,
    };
    let checkpoints = Checkpoints {
        timed: count(counts.timed),
        requested: count(counts.requested),
        reset: counter(counts.requested).and_then(|counter| UtcInstant::parse(counter.reset.at()?).ok()),
    };
    push_checkpoint_signals(&checkpoints, &read.observed_from, pressure);
    Ok(usize::from(row.is_some()))
}

fn cleanup<Own, Source: OperationalSource<Row>, Row: OwnRow>(
    capture: &SavedCapture<'_, Own, Source, Row>,
    fact: fn(RetentionSnapshot) -> Own,
) -> Result<ScanParts<Own, PostgresParts>> {
    let mut parts = ScanParts::new(ScanSources::AsRead);
    let rows = capture.rows().map(cleanup_row);
    let Some(retention) = RetentionSnapshot::from_rows(coverage(capture)?, rows, capture.complete)? else {
        return Ok(parts);
    };
    let mut pressure = ScanPressure::default();
    project_cleanup(&mut pressure, retention);
    parts.pressure = Some(pressure.base);
    parts.facts = pressure.native.retention.map(fact).into_iter().collect();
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
