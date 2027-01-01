//! What the checks do with each saved capture of ClickHouse, for a scan that runs without a server.

use culprit_check_kit::storage::storage_rows;
use culprit_model::{
    Capability, NativeQueryIdentity, Result, Source as DeclaredSource, SourceOutcome, StateSourceCoverage, UtcInstant,
    coverage::read_outcome, derived_diagnosis::EvidenceUse, error_detail::DeliveryProblem, locate_error,
};
use culprit_protocol::{
    DatasetFields::{self, *},
    declared_reads::CheckedRows,
    own_rows::{Lends, RowSource, StoredRow},
    saved_catalog::NoSavedCatalog,
    saved_scan::{
        CaptureSubject, LoggedWork, OnlyLive, OwnParts, RowsBySource, SavedCapture, SavedIndexReads, SavedScans,
        SavedSource, ScanAnswer, ScanParts, ScanRead, ScanSources, ScanUse, StatementRow,
    },
};
use std::convert::Infallible;

use crate::{
    evidence::{
        CapturedWorkload, ClickHouseActivityMinute, ClickHouseObservation, ClickHouseQueryFamily,
        ClickHouseQueryResources, ClickhouseFact,
    },
    logged_hours::logged_work,
    own_rows::described,
    reads::{
        ActivityMinutes, DISK_TIMINGS, DeclaredRead, Operational as SystemTables, RecipeKind, SAVED_READS, WorkloadLog,
        qualify_operational, query_families::QueryFamilies,
    },
};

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
        let kinds = [RecipeKind::Operational, RecipeKind::NodeHealth];
        let saved = SAVED_READS.iter().filter(|saved| kinds.iter().any(|kind| saved.asked_for.contains(kind)));
        saved.map(|saved| (saved.read.source.name, Some(saved.read_by))).collect()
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
    for (point, &(row, saved)) in points.iter().zip(&capture.rows) {
        let itself = checked_subject(checked(saved), point)?;
        let subjects = point.incident_subject().into_iter().chain(itself);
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
    let observed = points.into_iter().zip(&capture.rows).map(|(point, &(_, saved))| point.in_a_scan(checked(saved)));
    parts.observed = observed.collect::<Result<_>>()?;
    Ok(parts)
}

/// The rows of the read that this row is from, if a check looks at them as they are.
fn checked(row: &impl StoredRow) -> Option<CheckedRows> {
    let source = row.sample().source;
    SAVED_READS.iter().find(|saved| saved.read.source.name == source.as_str())?.checked
}

/// What the check names for this row. The row of another read is an error.
fn checked_subject(checked: Option<CheckedRows>, point: &ClickHouseObservation) -> Result<Option<String>> {
    let Some(rows) = checked else { return Ok(None) };
    let foreign = || locate_error!(DeliveryProblem::Integrity.error());
    rows.subject(point.row()).map(Some).ok_or_else(foreign)
}

/// `None` for a report that didn't read the log.
fn work_of_hours<Source: RowSource<Row>, Row: StoredRow>(
    capture: &SavedCapture<'_, ClickhouseFact, Source, Row>,
    families: &[&ClickHouseQueryFamily],
    statements: Vec<StatementRow>,
) -> Option<LoggedWork> {
    let header = capture.source.operational_header()?;
    let log = header.sources.iter().find(|read| read.source.as_str() == QueryFamilies::READ.source.name)?;
    logged_work(&UtcInstant::parse(&header.observed_from).ok()?, log, families, statements)
}

/// How the read of the minutes ended, by the name that the checks know their disk timings by.
fn disk_timings<Source: RowSource<Row>, Row: StoredRow>(
    capture: &SavedCapture<'_, ClickhouseFact, Source, Row>,
) -> Result<Option<SourceOutcome>> {
    let Some(header) = capture.source.operational_header() else { return Ok(None) };
    let Some(read) = header.sources.iter().find(|read| read.source.as_str() == ActivityMinutes::READ.source.name)
    else {
        return Ok(None);
    };
    let rows = capture.rows().filter(|row| row.sample().source.as_str() == ActivityMinutes::READ.source.name).count();
    let timings = StateSourceCoverage { source: DISK_TIMINGS.name.into(), ..read.clone() };
    read_outcome(&timings, rows, capture.complete).map(Some)
}

#[cfg(test)]
mod tests;
