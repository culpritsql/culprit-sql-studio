//! What a saved capture of SQL Server says about a database, for a scan that runs without a server.

use crate::{
    activity::waits::{database_waits, supports_synchronous_refresh},
    backup_history,
    catalog::{
        database_properties::{DATABASE_PROPERTIES_SOURCE, DatabasePropertiesRead},
        index_operations::summary,
        projection::MssqlIndexExt,
    },
    dataset::{DatabaseAnalysis, DatasetRules, MssqlDataset},
    facts::{MssqlFact, selected::SelectedRead, snapshot::SnapshotSample},
    operations::reads::cleanup::RetainedCleanup,
    plan_cache::{
        grants::StatementGrantSnapshot,
        runtime::read::{
            CachedRuntimeRead, CachedRuntimeReadOrigin, RuntimeSample, StatementSource, cached_statement_read_id,
        },
        summary::PlanCacheSummary,
    },
    plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
    pressure_checks::utilization::limits_in_use,
    query_spills,
    query_store::{
        self, RecordedMode,
        compilation::{capture::EditableCompilationSample, saved},
    },
    read_sources::{activity::STATEMENT_GRANTS, catalog::SEQUENCE_CAPACITY, resources::FILE_LATENCY},
    reads::DeclaredRead,
    request_work::page_waits::shared_thing,
    resources::{
        reads::storage_io,
        sample::{ResourcePoint, ResourceSample},
        space::read::{StorageEvidence, StorageRead, StorageSource},
    },
    scan::MssqlScanOriginals,
    snapshot_facts::MssqlSnapshotFacts,
    suspect_pages::{self, PageHistorySample},
    workload_advice::TuningAdvice,
};
use culprit_check_kit::storage::storage_rows;
use culprit_model::{
    Capability, Error, LocalizedText, MeasurementScope, POSTURE_SOURCE, Result, Source as DeclaredSource, SourceId,
    SourceState, StateSourceCoverage,
    catalog::{MissingIndex, Setting},
    coverage::read_outcome,
    derived_diagnosis::EvidenceUse,
    error_detail::DeliveryProblem,
    finding::FindingCause,
    locate_error, message,
    resources::{FileIoCounters, Pressure, Replica},
};
use culprit_protocol::{
    DatasetFields, StateSnapshotDescription,
    activity::{ActivityLock, RequestPoint, RequestSession},
    captured_snapshot::{OperationalSource, history::HistorySource},
    query_definitions::{DefinitionSource, QueryDefinition},
    saved_scan::{
        CaptureSubject, CopyFact, DatabaseWaits, ObservedFact, OnlyLive, OwnParts, RowsBySource, SavedCapture,
        SavedIndexReads, SavedRow, SavedScans, SavedSource, ScanAnswer, ScanParts, ScanRead, ScanSources, ScanUse,
    },
    source_observation::CollectionSource,
    wait_semantics::{WaitCounterObservation, counters::WaitCounterRead},
};
use std::{collections::BTreeMap, convert::Infallible};

mod rows;

/// A live scan reads the advice beside the history that it comes from, and needs the history for it. The saved advice
/// stands on its own.
const SAVED_TUNING: DeclaredSource =
    DeclaredSource { delivers: crate::sources::QUERY_STORE.delivers, ..crate::sources::TUNING };

/// A live scan looks for the last check of a database together with its backups and settings.
const SAVED_INTEGRITY_CHECK: DeclaredSource =
    DeclaredSource { name: POSTURE_SOURCE, ..crate::sources::DATABASE_PROPERTIES };

type Fact<Session, Lock, Source, Row> = MssqlFact<RequestPoint<Session, Lock>, Source, Row>;
type Parts<Session, Lock, Source, Row> = Result<ScanParts<Fact<Session, Lock, Source, Row>, MssqlParts>>;
/// A capture whose rows aren't samples of their own.
type FactCapture<'a, Session, Lock, Source, Row> =
    SavedCapture<'a, Fact<Session, Lock, Source, Row>, Source, Fact<Session, Lock, Source, Row>>;

/// What only a scan of SQL Server has a place for.
pub enum MssqlParts {}

impl OwnParts for MssqlParts {
    type Scan = MssqlSnapshotFacts;
    type Index = MssqlIndexExt;
    type Costs = Infallible;
}

/// A host's capture, as these reads take it.
pub trait ScanSource<Row>:
    CollectionSource
    + StorageSource
    + OperationalSource<Row, NativeDataset: From<MssqlDataset> + PartialEq>
    + HistorySource<Record: for<'a> From<&'a QueryDefinition>>
    + DefinitionSource
    + StatementSource
    + Clone
{
}

impl<Source, Row> ScanSource<Row> for Source where
    Source: CollectionSource
        + StorageSource
        + OperationalSource<Row, NativeDataset: From<MssqlDataset> + PartialEq>
        + HistorySource<Record: for<'a> From<&'a QueryDefinition>>
        + DefinitionSource
        + StatementSource
        + Clone
{
}

/// A host's row, as these reads take it.
pub trait ScanRow<Fact>:
    SavedRow
    + ResourceSample
    + SnapshotSample<NativeFact = Fact>
    + StorageEvidence
    + EditableCompilationSample
    + RuntimeSample
    + PageHistorySample
    + Clone
{
}

impl<Row, Fact> ScanRow<Fact> for Row where
    Row: SavedRow
        + ResourceSample
        + SnapshotSample<NativeFact = Fact>
        + StorageEvidence
        + EditableCompilationSample
        + RuntimeSample
        + PageHistorySample
        + Clone
{
}

impl<Session, Lock, Source, Row> SavedScans<Source, Row> for Fact<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: ScanSource<Row> + 'static,
    Row: ScanRow<Self> + 'static,
{
    type Recorded = MssqlParts;
    type Catalog = Self;

    fn use_in_scan(source: SavedSource<MssqlDataset>) -> ScanAnswer<Self, Source, Row> {
        use DatasetFields::*;
        let rows_for = |analysis| match analysis {
            DatabaseAnalysis::PlanCache => ScanRead::Rows(plan_cache),
            DatabaseAnalysis::Waits => ScanRead::Waits(waits),
            DatabaseAnalysis::LastFullBackup => ScanRead::Rows(last_full_backup),
            DatabaseAnalysis::SuggestedIndexes => ScanRead::Rows(suggested_indexes),
            DatabaseAnalysis::IndexCounters => ScanRead::Rows(index_counters),
            DatabaseAnalysis::Tuning => ScanRead::Facts(tuning),
            DatabaseAnalysis::Compilations => ScanRead::WithStatements(compilations),
            DatabaseAnalysis::MemoryGrants => ScanRead::Rows(memory_grants),
            DatabaseAnalysis::Spills => ScanRead::WithStatements(spills),
            DatabaseAnalysis::DamagedPages => ScanRead::Rows(damaged_pages),
        };
        if let SavedSource::Snapshot(dataset) = source
            && let Some(read) = DeclaredRead::of(dataset)
        {
            return read.read_by().map(rows_for);
        }
        match source {
            SavedSource::QueryHistory | SavedSource::DeadlockHistory => ScanUse::Shared,
            SavedSource::ResourceHistory => ScanUse::Read(ScanRead::Limits(limits_in_use)),
            SavedSource::Activity => ScanUse::Read(ScanRead::SharedWaits(shared_thing)),
            SavedSource::Snapshot(dataset) => match dataset {
                Operational => ScanUse::Read(ScanRead::Rows(operational)),
                Cleanup => ScanUse::Read(ScanRead::Rows(cleanup)),
                Settings | Tables | Indexes | Columns | Statistics | ForeignKeys | CheckConstraints | Triggers
                | Partitions => ScanUse::Shared,
                Objects | RetainedPlans => ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures),
                CurrentRequestWork | ReadableSecondaryRecovery | NativeFailures => {
                    ScanUse::EvidenceOnly(EvidenceUse::Incidents)
                }
                Jobs => ScanUse::EvidenceOnly(EvidenceUse::Report),
                Replication => ScanUse::Read(ScanRead::Copies(copy)),
                StatementCounters | StatementDefinitions | Sequences | MaintenanceProgress => ScanUse::NotCollected,
                Native(dataset) => dataset.scan_use().map(rows_for),
            },
        }
    }

    fn use_for_a_server(source: SavedSource<MssqlDataset>) -> Option<ScanAnswer<Self, Source, Row>> {
        match source {
            // The server's own event session is the only record of the deadlocks where a database can't be asked for
            // them.
            SavedSource::DeadlockHistory => Some(ScanUse::Shared),
            // A pool and a managed instance have limits of their own.
            SavedSource::ResourceHistory => Some(ScanUse::Read(ScanRead::Limits(limits_in_use))),
            SavedSource::Activity => Some(ScanUse::EvidenceOnly(EvidenceUse::Incidents)),
            SavedSource::QueryHistory | SavedSource::Snapshot(_) => None,
        }
    }

    fn supplies(source: SavedSource<MssqlDataset>) -> &'static [DeclaredSource] {
        let dataset = match source {
            SavedSource::Snapshot(DatasetFields::Operational) => return &[SAVED_INTEGRITY_CHECK],
            SavedSource::Snapshot(DatasetFields::Native(dataset)) => dataset,
            _ => return &[],
        };
        match dataset.scan_use() {
            ScanUse::Read(DatabaseAnalysis::SuggestedIndexes) => &[crate::sources::MISSING_INDEXES],
            ScanUse::Read(DatabaseAnalysis::Tuning) => &[SAVED_TUNING],
            _ => &[],
        }
    }

    fn only_live(_: Capability) -> Option<OnlyLive> {
        None
    }

    fn index_reads() -> Option<SavedIndexReads> {
        // The number of an index is free again once somebody drops it.
        Some(SavedIndexReads {
            scope: MssqlScanOriginals::INDEX_USAGE_SCOPE,
            new_index_has_new_id: false,
            id_names_member: None,
        })
    }

    fn rows(source: SavedSource<MssqlDataset>, subject: CaptureSubject) -> RowsBySource {
        rows::of(source, subject)
    }

    /// The host sums up its captures with those of the other engines.
    fn shown_as_recorded(
        _: DatasetFields<MssqlDataset>,
        _: &SavedCapture<'_, Self, Source, Row>,
    ) -> Result<Option<Vec<Self>>> {
        Ok(None)
    }
}

fn operational<Session, Lock, Source, Row>(
    capture: &SavedCapture<'_, Fact<Session, Lock, Source, Row>, Source, Row>,
) -> Parts<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: ScanSource<Row> + 'static,
    Row: ScanRow<Fact<Session, Lock, Source, Row>> + 'static,
{
    let sources = &header(capture.source)?.sources;
    let mut outcomes = Vec::new();
    let mut parts = ScanParts::new(ScanSources::AsRead);
    parts.pressure = oldest_transaction(capture)?;
    if let Some(read) = sources.iter().find(|read| read.source == FILE_LATENCY.id) {
        let files = files_of(capture);
        outcomes.push(read_outcome(read, files.len(), capture.complete)?);
        let context = capture.source.operational_context()?;
        let database = context.target.database().ok_or_else(|| locate_error!(invalid()))?;
        let used: Vec<_> = files.iter().filter_map(|(row, file)| Some((*row, storage_io::used_file(file)?))).collect();
        parts.about = storage_rows(&database.database, used.iter().map(|(row, file)| (*row, file)));
        parts.pressure.get_or_insert_default().keep_files(used.into_iter().map(|(_, file)| file).collect());
    }
    if let Some(read) = sources.iter().find(|read| read.source == SEQUENCE_CAPACITY.id) {
        let rows = capture.rows.iter().filter(|(_, row)| row.sample().source.as_str() == SEQUENCE_CAPACITY.id);
        let sequences = rows.map(|(position, row)| {
            let sequence = row.sequence().cloned().ok_or_else(|| locate_error!(invalid()))?;
            Ok(((sequence.name.clone(), *position), sequence))
        });
        let (about, sequences): (Vec<_>, Vec<_>) = sequences.collect::<Result<Vec<_>>>()?.into_iter().unzip();
        parts.about.extend(about);
        outcomes.push(read_outcome(read, sequences.len(), capture.complete)?);
        parts.sequences = Some(sequences);
    }
    if sources.iter().any(|entry| StorageRead::recognizes(&entry.source)) {
        let storage = StorageRead::from_source(capture.source, capture.rows(), capture.complete)?;
        outcomes.extend(storage.source_outcomes()?);
        parts.spaces = Some(storage.projected_spaces().collect());
        parts.facts.push(MssqlFact::Storage(Box::new(storage)));
    }
    if let Some(position) = position(&capture.rows, |source, _| source == DATABASE_PROPERTIES_SOURCE) {
        let properties = DatabasePropertiesRead::from_rows(capture.source, capture.rows(), capture.complete)?;
        if let Some(check) = properties.retained_integrity_check() {
            parts.measured.push((FindingCause::IntegrityCheckAge, position));
            parts.upkeep = Some(check.reading());
        }
    }
    // Azure SQL Database keeps no list of damaged pages, and its capture says so.
    if let Some(read) = sources.iter().find(|read| read.source == suspect_pages::SOURCE) {
        outcomes.push(read_outcome(read, 0, capture.complete)?);
    }
    parts.sources = ScanSources::Explained(outcomes);
    Ok(parts)
}

/// How long the server took to read and write each file, with the position of the row.
fn files_of<'a, Session, Lock, Source, Row>(
    capture: &SavedCapture<'a, Fact<Session, Lock, Source, Row>, Source, Row>,
) -> Vec<(usize, &'a FileIoCounters)>
where
    Row: ResourceSample,
{
    let files = capture.rows.iter().filter_map(|&(position, row)| match row.resource_point() {
        Some(ResourcePoint::FileIo(file)) => Some((position, file)),
        _ => None,
    });
    files.collect()
}

fn cleanup<Session, Lock, Source, Row>(
    capture: &SavedCapture<'_, Fact<Session, Lock, Source, Row>, Source, Row>,
) -> Parts<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: ScanSource<Row> + 'static,
    Row: ScanRow<Fact<Session, Lock, Source, Row>> + 'static,
{
    let mut parts = ScanParts::new(ScanSources::AsRead);
    parts.pressure = oldest_transaction(capture)?;
    Ok(parts)
}

fn oldest_transaction<Session, Lock, Source, Row>(
    capture: &SavedCapture<'_, Fact<Session, Lock, Source, Row>, Source, Row>,
) -> Result<Option<Pressure>>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: ScanSource<Row> + 'static,
    Row: ScanRow<Fact<Session, Lock, Source, Row>> + 'static,
{
    let oldest = RetainedCleanup::from_rows(capture.source, capture.rows())?.oldest();
    Ok(oldest.map(|oldest| Pressure { oldest_transaction: Some(oldest), ..Default::default() }))
}

fn plan_cache<Session, Lock, Source, Row>(
    capture: &SavedCapture<'_, Fact<Session, Lock, Source, Row>, Source, Row>,
) -> Parts<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: ScanSource<Row> + 'static,
    Row: ScanRow<Fact<Session, Lock, Source, Row>> + 'static,
{
    let samples = capture
        .rows
        .iter()
        .map(|&(position, row)| PlanCacheSummary::recorded_counter(row).map(|sample| (position, sample)));
    let read = PlanCacheSummary::retained(&header(capture.source)?.sources, samples, capture.complete)?;
    let mut parts = ScanParts::new(ScanSources::AsRead);
    let advised = read.iter().flat_map(|read| &read.advice_positions);
    parts.measured = advised.map(|&position| (FindingCause::PlanCache, position)).collect();
    let plan_cache = read.map(|read| read.application);
    parts.recorded = Some(MssqlSnapshotFacts { plan_cache, ..Default::default() });
    Ok(parts)
}

fn last_full_backup<Session, Lock, Source, Row>(
    capture: &SavedCapture<'_, Fact<Session, Lock, Source, Row>, Source, Row>,
) -> Parts<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: ScanSource<Row> + 'static,
    Row: ScanRow<Fact<Session, Lock, Source, Row>> + 'static,
{
    let scope = capture.scope.ok_or_else(|| locate_error!(invalid()))?;
    let SelectedRead::BackupHistory(read) = scope.selected_read(header(capture.source)?, capture.source)? else {
        return Err(locate_error!(invalid()));
    };
    let report = read.explain_rows(capture.rows(), capture.complete)?;
    let mut parts = ScanParts::new(ScanSources::Explained(vec![backup_history::source_outcome(&report)?]));
    let Some(backup) = backup_history::last_full_backup(&report) else { return Ok(parts) };
    if let Some(entry) = backup.observation_key() {
        let position = position(&capture.rows, |source, key| source == backup_history::SOURCE && key == entry)
            .ok_or_else(|| locate_error!(invalid()))?;
        parts.measured.push((FindingCause::FullBackupAge, position));
    }
    parts.upkeep = Some(backup.reading());
    Ok(parts)
}

/// An availability replica or a geo link. Hyperscale's own copies share the storage, and their rows say no lag.
fn copy<Session, Lock, Source, Row>(fact: CopyFact<'_, Fact<Session, Lock, Source, Row>>) -> Option<Replica> {
    match fact {
        CopyFact::Own(MssqlFact::AvailabilityGroup(row)) => row.scan_summary(),
        CopyFact::Own(MssqlFact::GeoLink(row)) => row.scan_summary(),
        CopyFact::Own(MssqlFact::AzureReplicaState(row)) => row.scan_summary(),
        _ => None,
    }
}

/// What the optimizer asked for. The check needs the tables and indexes of the same database beside it.
fn suggested_indexes<Session, Lock, Source, Row>(
    capture: &SavedCapture<'_, Fact<Session, Lock, Source, Row>, Source, Row>,
) -> Parts<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: ScanSource<Row> + 'static,
    Row: ScanRow<Fact<Session, Lock, Source, Row>> + 'static,
{
    let requests = capture.rows().map(|row| match row.native_fact() {
        Some(MssqlFact::MssqlMissingIndex(request)) => Ok(MissingIndex::from(request.as_ref().clone())),
        _ => Err(locate_error!(invalid())),
    });
    let mut parts = ScanParts::new(ScanSources::AsRead);
    parts.suggested_indexes = Some(requests.collect::<Result<_>>()?);
    Ok(parts)
}

/// The waits on each index since its metadata was loaded. The host puts them on the saved indexes of the same database.
fn index_counters<Session, Lock, Source, Row>(
    capture: &SavedCapture<'_, Fact<Session, Lock, Source, Row>, Source, Row>,
) -> Parts<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: ScanSource<Row> + 'static,
    Row: ScanRow<Fact<Session, Lock, Source, Row>> + 'static,
{
    let rows = capture.rows().map(|row| match row.native_fact() {
        Some(MssqlFact::MssqlIndexOperations(row)) => Ok(row.as_ref()),
        _ => Err(locate_error!(invalid())),
    });
    let summary = summary::summarize(rows.collect::<Result<Vec<_>>>()?)?;
    let [read] = header(capture.source)?.sources.as_slice() else { return Err(locate_error!(invalid())) };
    let outcomes = summary.sources().into_iter().map(|counted| {
        let read = StateSourceCoverage { source: counted.source.name.into(), ..read.clone() };
        let mut outcome = read_outcome(&read, capture.rows.len(), capture.complete)?;
        if outcome.state == SourceState::Collected {
            match counted.gap {
                Some(gap) => (outcome.state, outcome.reason) = (SourceState::Partial, Some(gap.into())),
                None if counted.rows == 0 => outcome.state = SourceState::Empty,
                None => {}
            }
        }
        Ok(outcome)
    });
    let mut parts = ScanParts::new(ScanSources::Explained(outcomes.collect::<Result<_>>()?));
    parts.catalog = Some(Box::new(move |catalog| summary.record(catalog)));
    Ok(parts)
}

/// What Query Store and automatic tuning advise.
fn tuning<Session, Lock, Source, Row>(
    capture: &FactCapture<'_, Session, Lock, Source, Row>,
) -> Parts<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: ScanSource<Row> + 'static,
    Row: ScanRow<Fact<Session, Lock, Source, Row>> + 'static,
{
    let rows = capture.rows().map(|fact| fact.tuning_evidence().ok_or_else(|| locate_error!(invalid())));
    let rows = rows.collect::<Result<Vec<_>>>()?;
    let state = Setting::named(capture.settings, query_store::settings::ACTUAL_STATE);
    let state = state.and_then(|state| RecordedMode::from_setting(&state.value));
    let readable = state.map(|state| matches!(state, RecordedMode::Readable(_)));
    let sources = &header::<Row, Source>(capture.source)?.sources;
    let (tuning, outcomes) = TuningAdvice::from_saved(sources, &rows, capture.complete, readable)?;
    let mut parts = ScanParts::new(ScanSources::Explained(outcomes));
    parts.recorded = tuning.map(|tuning| MssqlSnapshotFacts { tuning: Some(tuning), ..Default::default() });
    Ok(parts)
}

/// How often queries were compiled, and whether their statements ask for it.
fn compilations<Session, Lock, Source, Row>(
    capture: &SavedCapture<'_, Fact<Session, Lock, Source, Row>, Source, Row>,
) -> Parts<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: ScanSource<Row> + 'static,
    Row: ScanRow<Fact<Session, Lock, Source, Row>> + 'static,
{
    let [read] = header(capture.source)?.sources.as_slice() else { return Err(locate_error!(invalid())) };
    let outcome = read_outcome(read, capture.rows.len(), capture.complete)?;
    let context = capture.source.operational_context()?;
    let rows: Vec<_> = capture.rows().collect();
    let (read, outcome) = saved::read(context, rows.into_iter(), outcome, capture.statements)?;
    let mut parts = ScanParts::new(ScanSources::Explained(vec![outcome]));
    parts.facts.push(MssqlFact::QueryCompilation(Box::new(read)));
    parts.about = capture.rows.iter().map(|(position, row)| (row.sample().key.to_owned(), *position)).collect();
    Ok(parts)
}

/// How much memory the cached statements reserved and used. A finding names its entry in the cache.
fn memory_grants<Session, Lock, Source, Row>(
    capture: &SavedCapture<'_, Fact<Session, Lock, Source, Row>, Source, Row>,
) -> Parts<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: ScanSource<Row> + 'static,
    Row: ScanRow<Fact<Session, Lock, Source, Row>> + 'static,
{
    let rows = capture.rows().map(|row| match row.native_fact() {
        Some(MssqlFact::MssqlStatementGrants(grants)) => Ok(grants.as_ref().clone()),
        _ => Err(locate_error!(invalid())),
    });
    let grants = StatementGrantSnapshot {
        capture: capture.identity.clone(),
        description: capture.source.clone(),
        observations: rows.collect::<Result<_>>()?,
    };
    let mut parts = ScanParts::new(ScanSources::AsRead);
    for (row, &(position, _)) in grants.observations.iter().zip(&capture.rows) {
        parts.about.push((grants.entry_key(row)?, position));
    }
    parts.observed.push(ObservedFact {
        source: STATEMENT_GRANTS.id,
        scope: MeasurementScope::Database,
        fact: MssqlFact::StatementGrants(Box::new(grants)),
    });
    Ok(parts)
}

/// How much the cached statements wrote to tempdb for lack of memory. The texts come from the saved query history.
fn spills<Session, Lock, Source, Row>(
    capture: &SavedCapture<'_, Fact<Session, Lock, Source, Row>, Source, Row>,
) -> Parts<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: ScanSource<Row> + 'static,
    Row: ScanRow<Fact<Session, Lock, Source, Row>> + 'static,
{
    let [source] = header(capture.source)?.sources.as_slice() else { return Err(locate_error!(invalid())) };
    let mut outcome = read_outcome(source, capture.rows.len(), capture.complete)?;
    outcome.source = SourceId::from_static(CACHED_RUNTIME_READ_SOURCE);
    let mut read = CachedRuntimeRead {
        origin: CachedRuntimeReadOrigin::NativeRead { read_id: cached_statement_read_id(capture.identity)? },
        description: capture.source.clone(),
        observations: capture.rows().cloned().collect(),
        read_complete: capture.complete,
        statements: BTreeMap::new(),
    };
    if outcome.state == SourceState::Collected && !query_spills::counts_every_spill(&read) {
        outcome.state = SourceState::Partial;
        outcome.reason = Some(LocalizedText::new(message!("evidence.query_spills_counter")));
    }
    if let Some(saved) = capture.statements {
        read.statements = query_spills::texts(&read, saved)?;
    }
    let mut parts = ScanParts::new(ScanSources::Explained(vec![outcome]));
    parts.about = capture
        .rows
        .iter()
        .filter_map(|(position, row)| Some((query_spills::statement_of(row.cached_runtime()?)?, *position)))
        .collect();
    parts.facts.push(MssqlFact::CachedRuntime(Box::new(read)));
    Ok(parts)
}

/// The pages that the server itself found damaged. A finding names the database, and all its pages are in one row.
fn damaged_pages<Session, Lock, Source, Row>(
    capture: &SavedCapture<'_, Fact<Session, Lock, Source, Row>, Source, Row>,
) -> Parts<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: ScanSource<Row> + 'static,
    Row: ScanRow<Fact<Session, Lock, Source, Row>> + 'static,
{
    let [source] = header(capture.source)?.sources.as_slice() else { return Err(locate_error!(invalid())) };
    let outcome = read_outcome(source, capture.rows.len(), capture.complete)?;
    let samples = capture.rows().map(|row| row.page_history().ok_or_else(|| locate_error!(invalid())));
    let samples = samples.collect::<Result<Vec<_>>>()?;
    let read = suspect_pages::of_saved(capture.source.operational_context()?, source, &samples, capture.complete)?;
    let mut parts = ScanParts::new(ScanSources::Explained(vec![outcome]));
    parts.about = samples.iter().zip(&capture.rows).map(|(saved, row)| (saved.row.database.clone(), row.0)).collect();
    parts.recorded = Some(MssqlSnapshotFacts { suspect_pages: Some(read), ..Default::default() });
    Ok(parts)
}

fn waits(read: &WaitCounterRead<'_>, rows: &[&WaitCounterObservation]) -> Result<DatabaseWaits> {
    let refreshes = rows.iter().enumerate().filter(|(_, row)| supports_synchronous_refresh(row));
    Ok(DatabaseWaits {
        waits: database_waits(read)?,
        measured: refreshes.map(|(position, _)| (FindingCause::SynchronousStatisticsRefresh, position)).collect(),
    })
}

fn header<Row, Source: OperationalSource<Row>>(
    source: &Source,
) -> Result<&StateSnapshotDescription<DatasetFields<Source::NativeDataset>>> {
    source.operational_header().ok_or_else(|| locate_error!(invalid()))
}

fn position<Row: SnapshotSample>(rows: &[(usize, &Row)], is: impl Fn(&str, &str) -> bool) -> Option<usize> {
    let matches = |row: &Row| {
        let sample = row.sample_identity();
        is(sample.source.as_str(), sample.key)
    };
    rows.iter().find(|(_, row)| matches(row)).map(|&(position, _)| position)
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}
