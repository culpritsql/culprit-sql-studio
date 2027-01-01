//! What the checks do with each saved capture of ClickHouse, for a scan that runs without a server.

use culprit_check_kit::{SharedCheck, storage::storage_rows};
use culprit_model::{
    Capability, MeasurementScope, NativeQueryIdentity, Result, Source as DeclaredSource, SourceOutcome,
    StateSourceCoverage, UtcInstant, coverage::read_outcome, derived_diagnosis::EvidenceUse,
};
use culprit_protocol::{
    DatasetFields::{self, *},
    own_rows::{Lends, RowSource, StoredRow},
    saved_catalog::NoSavedCatalog,
    saved_scan::{
        CaptureSubject, LoggedWork, ObservedFact, OnlyLive, OwnParts, RowUse, RowsBySource, SavedCapture,
        SavedIndexReads, SavedScans, SavedSource, ScanAnswer, ScanParts, ScanRead, ScanSources, ScanUse, StatementRow,
        rows_by_source,
    },
};
use std::convert::Infallible;

use crate::{
    ClickhouseCheck,
    disk_space::measured_disk,
    evidence::{
        CapturedWorkload, ClickHouseActivityMinute, ClickHouseObservation, ClickHouseQueryFamily,
        ClickHouseQueryResources, ClickhouseFact, SCAN_OBSERVATION_SOURCE,
    },
    logged_hours::logged_work,
    own_rows::described,
    reads::{
        DISK_TIMINGS, DeclaredRead, Operational as SystemTables, RecipeKind, WorkloadLog, qualify_operational, recipes,
        source_id::*,
    },
};

/// A condition starts from these rows, or they stand beside one.
const HEALTH: RowUse = RowUse::Judged(&[ClickhouseCheck::ClickhouseHealth.name()]);

const DECIDED: &[(&str, RowUse)] = &[
    (
        CLICKHOUSE_ACTIVITY_MINUTES,
        RowUse::Judged(&[ClickhouseCheck::ClickhouseHealth.name(), SharedCheck::SlowStorage.name()]),
    ),
    (CLICKHOUSE_ASYNC_INSERTS, HEALTH),
    (CLICKHOUSE_DISK_SPACE, RowUse::Judged(&[ClickhouseCheck::DiskSpace.name()])),
    (CLICKHOUSE_DISTRIBUTED_REGRESSIONS, HEALTH),
    (CLICKHOUSE_DISTRIBUTION_QUEUE, HEALTH),
    (CLICKHOUSE_EXECUTION_PRESSURE, HEALTH),
    (CLICKHOUSE_FAILURES, HEALTH),
    (CLICKHOUSE_MERGES, HEALTH),
    (CLICKHOUSE_MUTATIONS, HEALTH),
    (CLICKHOUSE_NODE_MINUTES, HEALTH),
    (CLICKHOUSE_NODE_STATEMENTS, HEALTH),
    (CLICKHOUSE_PARTS, HEALTH),
    (CLICKHOUSE_PART_LIMITS, RowUse::Judged(&[ClickhouseCheck::PartLimit.name()])),
    (CLICKHOUSE_PART_MINUTES, HEALTH),
    (CLICKHOUSE_QUERY_FAMILIES, HEALTH),
    (CLICKHOUSE_REPLICAS, HEALTH),
    (CLICKHOUSE_REPLICATION_QUEUE, HEALTH),
    (CLICKHOUSE_RUNNING_STATEMENTS, HEALTH),
    (CLICKHOUSE_SENDING_STOPS, HEALTH),
    (CLICKHOUSE_VIEW_EVENTS, HEALTH),
    (CLICKHOUSE_WORKER_EXECUTIONS, HEALTH),
    (CLICKHOUSE_WORKER_POOL_WINDOW, HEALTH),
];

/// The one part of a scan that only ClickHouse has.
pub struct ClickhouseParts;

impl OwnParts for ClickhouseParts {
    type Scan = Infallible;
    type Index = Infallible;
    type Costs = ClickHouseQueryResources;
}

impl<Source, Row> SavedScans<Source, Row> for ClickhouseFact
where
    Source: RowSource<Row> + 'static,
    Row: StoredRow + Lends<Self> + 'static,
{
    type Recorded = ClickhouseParts;
    type Catalog = NoSavedCatalog;

    fn use_in_scan(source: SavedSource<Infallible>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::Activity => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
            SavedSource::QueryHistory | SavedSource::ResourceHistory | SavedSource::DeadlockHistory => {
                ScanUse::NotCollected
            }
            SavedSource::Snapshot(dataset) => match dataset {
                Operational => ScanUse::Read(ScanRead::Rows(system_tables)),
                CurrentRequestWork => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
                StatementCounters
                | StatementDefinitions
                | Sequences
                | Cleanup
                | Replication
                | Settings
                | ReadableSecondaryRecovery
                | NativeFailures
                | Jobs
                | Tables
                | ForeignKeys
                | Columns
                | Statistics
                | Indexes
                | CheckConstraints
                | MaintenanceProgress
                | Objects
                | Triggers
                | Partitions
                | RetainedPlans => ScanUse::NotCollected,
                Native(dataset) => match dataset {},
            },
        }
    }

    fn use_for_a_server(source: SavedSource<Infallible>) -> Option<ScanAnswer<Self, Source, Row>> {
        // A node that waits for its worker pool, or runs out of processor time or memory, opens an incident. What the
        // checks look at comes with the captures of its databases.
        matches!(source, SavedSource::Snapshot(Operational)).then_some(ScanUse::EvidenceOnly(EvidenceUse::Incidents))
    }

    fn supplies(source: SavedSource<Infallible>) -> &'static [DeclaredSource] {
        match source {
            SavedSource::Snapshot(Operational) => &[WorkloadLog::READ.source, DISK_TIMINGS],
            _ => &[],
        }
    }

    fn only_live(_: Capability) -> Option<OnlyLive> {
        None
    }

    fn index_reads() -> Option<SavedIndexReads> {
        None
    }

    fn rows(source: SavedSource<Infallible>, _: CaptureSubject) -> RowsBySource {
        let SavedSource::Snapshot(Operational) = source else { return RowsBySource::new() };
        let reads = recipes()
            .filter(|recipe| matches!(recipe.kind, RecipeKind::Operational | RecipeKind::NodeHealth))
            .flat_map(|recipe| recipe.reads());
        rows_by_source(reads.map(|read| read.source.name), DECIDED)
    }

    /// Its rows are events and states of one moment. Added up, a failure would be counted twice.
    fn shown_as_recorded(
        dataset: DatasetFields<Infallible>,
        capture: &SavedCapture<'_, Self, Source, Row>,
    ) -> Result<Option<Vec<Self>>> {
        if !matches!(dataset, Operational) {
            return Ok(None);
        }
        let points = checked_points(capture.source, capture.scope, capture.rows(), capture.complete)?;
        Ok(Some(points.into_iter().map(|point| Self::Observation(Box::new(point))).collect()))
    }
}

/// The rows of one read, checked together against the read that they come from.
pub fn checked_points<'a, Source: RowSource<Row>, Row: StoredRow + Lends<ClickhouseFact> + 'a>(
    source: &Source,
    scope: Option<&ClickhouseFact>,
    rows: impl IntoIterator<Item = &'a Row>,
    complete: bool,
) -> Result<Vec<ClickHouseObservation>> {
    let rows = rows.into_iter().map(|row| (row.sample(), row.lend().and_then(ClickhouseFact::observation)));
    let read = SystemTables::bind_snapshot(described(source, scope)?, rows, complete)?;
    qualify_operational(&read, &read.description.target, &read.description.partition)?;
    Ok(read.rows.into_iter().map(|sample| sample.row).collect())
}

/// What the system tables said about one database: the statements that ran, and every trouble.
fn system_tables<Source: RowSource<Row>, Row: StoredRow + Lends<ClickhouseFact>>(
    capture: &SavedCapture<'_, ClickhouseFact, Source, Row>,
) -> Result<ScanParts<ClickhouseFact, ClickhouseParts>> {
    let points = checked_points(capture.source, capture.scope, capture.rows(), capture.complete)?;
    let mut parts = ScanParts::new(ScanSources::AsReadAnd(disk_timings(capture)?.into_iter().collect()));
    parts.pressure = ClickHouseActivityMinute::disk_reads(points.iter().filter_map(ClickHouseObservation::activity))?;
    let workload = ClickHouseObservation::project_captured_workload(&points)?;
    parts.workload = workload.map(CapturedWorkload::into_positioned).transpose()?;
    let (mut families, mut logged) = (Vec::new(), Vec::new());
    for (point, &(row, _)) in points.iter().zip(&capture.rows) {
        let subjects = point.incident_subject().into_iter().chain(measured_disk(point));
        parts.about.extend(subjects.map(|subject| (subject, row)));
        if let ClickHouseObservation::QueryFamily(family) = point {
            let id = family.family.clone();
            let qualifiers = point.identity().qualifiers;
            let identity = NativeQueryIdentity { query_id: id.clone(), qualifiers };
            // It's another row in each report, and yet the same query.
            let query = point.query().unwrap_or_else(|| identity.clone());
            logged.push(StatementRow { id: id.clone(), identity: query, sql: family.sample.clone(), row });
            parts.statements.push(StatementRow { id, identity, sql: family.sample.clone(), row });
            families.push(family);
        }
    }
    parts.logged = work_of_hours(capture, &families, logged);
    // Every minute is a part of the average, so a finding about the disks rests on all of them.
    let disks = parts.pressure.iter().flat_map(|pressure| &pressure.files).collect::<Vec<_>>();
    let minutes = points.iter().zip(&capture.rows).filter(|(point, _)| point.activity().is_some());
    let minutes = minutes.flat_map(|(_, &(row, _))| disks.iter().map(move |&file| (row, file)));
    parts.about.extend(storage_rows("", minutes));
    let observed = points.into_iter().map(|point| ObservedFact {
        source: SCAN_OBSERVATION_SOURCE,
        scope: MeasurementScope::Server,
        fact: ClickhouseFact::Observation(Box::new(point)),
    });
    parts.observed = observed.collect();
    Ok(parts)
}

/// `None` for a report that didn't read the log.
fn work_of_hours<Source: RowSource<Row>, Row: StoredRow>(
    capture: &SavedCapture<'_, ClickhouseFact, Source, Row>,
    families: &[&ClickHouseQueryFamily],
    statements: Vec<StatementRow>,
) -> Option<LoggedWork> {
    let header = capture.source.operational_header()?;
    let log = header.sources.iter().find(|read| read.source.as_str() == CLICKHOUSE_QUERY_FAMILIES)?;
    logged_work(&UtcInstant::parse(&header.observed_from).ok()?, log, families, statements)
}

/// How the read of the minutes ended, by the name that the checks know their disk timings by.
fn disk_timings<Source: RowSource<Row>, Row: StoredRow>(
    capture: &SavedCapture<'_, ClickhouseFact, Source, Row>,
) -> Result<Option<SourceOutcome>> {
    let Some(header) = capture.source.operational_header() else { return Ok(None) };
    let Some(read) = header.sources.iter().find(|read| read.source.as_str() == CLICKHOUSE_ACTIVITY_MINUTES) else {
        return Ok(None);
    };
    let rows = capture.rows().filter(|row| row.sample().source.as_str() == CLICKHOUSE_ACTIVITY_MINUTES).count();
    let timings = StateSourceCoverage { source: DISK_TIMINGS.name.into(), ..read.clone() };
    read_outcome(&timings, rows, capture.complete).map(Some)
}

#[cfg(test)]
mod tests;
