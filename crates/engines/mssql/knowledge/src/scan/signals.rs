//! Signals beyond time and reads: failed and cancelled runs, compile time and log volume per query (Query Store);
//! storage latency per file, logins, availability replicas; lock and latch waits per index; constraints SQL Server
//! doesn't trust. Reads use owned native sessions; a source failure becomes a note.

use std::collections::HashMap;

use crate::resources::scan_pressure::PressureReadings;
use culprit_model::NativeQueryIdentity;

use culprit_model::catalog::Setting;
use culprit_model::resources::Signal;
use culprit_model::{Coverage, WorkloadKind};

use crate::workload_advice::QueryStoreScope;

use crate::catalog::projection::{ProjectedIndex, ProjectedTable};
use crate::probe::Probe;
use crate::query_store::compilation::Compilation;
use crate::query_store::compilation::capture::CompilationRead as CompilationInventory;
use crate::query_store::reads::reader::Reader;
use crate::scan_workload::QueryStat;
use crate::session::SqlServerSession;
use crate::sources;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

/// Each original workload keeps its native query incarnation and runtime population. Borrowing participants
/// avoids a pooled workload and permits one independent native acquisition for every selected population.
pub struct QueryParticipant<'a> {
    pub query: &'a mut QueryStat,
    pub identity: Option<&'a NativeQueryIdentity>,
    pub compilation_statement: Option<&'a crate::query_store::reads::statement::CompilationStatement>,
    pub kind: Option<WorkloadKind>,
    pub runtime_scope: QueryStoreScope,
}

pub struct SignalInputs<'a> {
    pub tables: &'a mut [ProjectedTable],
    pub indexes: &'a mut [ProjectedIndex],
    pub settings: &'a mut Vec<Setting>,
    pub pressure: &'a mut Option<PressureReadings>,
}

pub struct SignalReads {
    pub compilation: Option<CompilationInventory>,
    pub coverage: [Coverage; 3],
}

pub async fn collect(
    client: &mut impl SqlServerSession,
    sessions: &impl crate::scan::ScanSessions,
    probe: &Probe,
    participants: &mut [QueryParticipant<'_>],
    compilation: CompilationRead,
    inputs: SignalInputs<'_>,
) -> SignalReads {
    let SignalInputs { tables, indexes, settings, pressure } = inputs;
    let mut coverage = Coverage::default();
    let compilation = if participants.iter().any(|participant| participant.kind == Some(WorkloadKind::IntervalHistory))
    {
        let captured =
            compilation.attach(&mut pressure.get_or_insert_with(PressureReadings::default).base, &mut coverage);
        for participant in
            participants.iter_mut().filter(|participant| participant.kind == Some(WorkloadKind::IntervalHistory))
        {
            let query = &mut participant.query;
            if let Some(width) = query.plan.as_ref().and_then(|plan| plan.output_row_bytes()) {
                query.costs.get_or_insert_with(Default::default).measurements.row_bytes = Some(width);
            }
        }
        captured
    } else {
        None
    };
    let index_coverage = if probe.can_read_dmvs() {
        crate::scan::areas::index_operations::collect(sessions, probe, tables, indexes).await
    } else {
        Coverage::default()
    };
    attach_table_metadata(client, tables, &mut coverage).await;
    let counters = pressure.get_or_insert_with(PressureReadings::default);
    if probe.can_read_dmvs() {
        // These native hash selectors collect shared cache candidates once. They do not assign grants or requests
        // to a Query Store population, even when that population contains the same statement hash.
        let hashes = participant_hashes(participants);
        if let Some(grants) =
            crate::scan::areas::grants::collect_application(sessions, probe, &mut coverage, &hashes).await
        {
            counters.grants.push(grants);
        }
        let azure = probe.is_azure_sql_database();
        let files =
            files(sessions, azure).await.map_err(|error| crate::sources::permission_hint(error, || probe.grant_hint()));
        if let Some(files) = coverage.read_rows(&sources::FILE_LATENCY, files) {
            counters.base.keep_files(files);
        }
    }
    let replication = crate::scan::areas::replication::collect(sessions, probe, settings, pressure).await;
    SignalReads { compilation, coverage: [index_coverage, replication, coverage] }
}

pub fn participant_hashes(participants: &[QueryParticipant<'_>]) -> Vec<String> {
    participants
        .iter()
        .filter_map(|participant| participant.query.query_hash.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

// ── per query ──────────────────────────────────────────────────────────────────────────────────────

#[derive(Default)]
pub struct CompilationRead {
    signals: Vec<Signal>,
    snapshot: Option<CompilationInventory>,
    coverage: Coverage,
}

impl CompilationRead {
    pub fn attach(
        self,
        pressure: &mut culprit_model::resources::Pressure,
        coverage: &mut Coverage,
    ) -> Option<CompilationInventory> {
        pressure.signals.extend(self.signals);
        coverage.merge(self.coverage);
        self.snapshot
    }

    pub fn failed(error: &culprit_model::Error) -> Self {
        let mut coverage = Coverage::default();
        coverage.source_failed(&sources::QUERY_COMPILATION, error);
        Self { coverage, ..Default::default() }
    }
}

pub struct PendingCompilationRead {
    observed_from: String,
    observed_until: String,
    compilations: culprit_model::Result<Vec<Compilation>>,
    database: culprit_model::Result<Vec<Signal>>,
}

/// The workload owner must complete its final authority check and close before it publishes this pending read.
pub async fn read_compilations<R: SqlServerSession>(
    reader: &mut Reader<R>,
    participants: &[QueryParticipant<'_>],
) -> PendingCompilationRead {
    let observed_from = chrono::Utc::now().to_rfc3339();
    let ids: Vec<String> = participants
        .iter()
        .filter(|participant| participant.kind == Some(WorkloadKind::IntervalHistory))
        .map(|participant| participant.query.id.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let compilations = reader.compilations(&ids).await;
    let database = match &compilations {
        Err(error) if crate::session::stops_remaining_reads(error) => Err(error.clone()),
        _ => reader.database_compiles().await,
    };
    let observed_until = chrono::Utc::now().to_rfc3339();
    PendingCompilationRead { observed_from, observed_until, compilations, database }
}

impl PendingCompilationRead {
    pub fn finish(
        self,
        window_minutes: u32,
        participants: &mut [QueryParticipant<'_>],
        shutdown: culprit_protocol::SourceShutdown,
        context: Option<culprit_protocol::NativeReadContext>,
    ) -> CompilationRead {
        let mut coverage = Coverage::default();
        clear_compilations(participants);
        if let Err(error) = culprit_protocol::confirm_shutdown(shutdown, Ok(())) {
            coverage.source_failed(&sources::QUERY_COMPILATION, &error);
            return CompilationRead { coverage, ..Default::default() };
        }
        let mut compilations = coverage.read(&sources::QUERY_COMPILATION, self.compilations);
        let definitions_consistent =
            compilations.as_mut().is_none_or(|rows| bind_compilation_statements(rows, participants));
        let captured = compilations
            .as_ref()
            .map(|rows| CompilationInventory::from_readings(rows, self.observed_from, self.observed_until, context));
        let snapshot = captured.and_then(|result| coverage.read(&sources::QUERY_COMPILATION, result));
        let complete =
            compilations.is_none_or(|compilations| attach_compilations(participants, compilations, window_minutes));
        let signals = coverage.read(&sources::QUERY_COMPILATION, self.database).unwrap_or_default();
        if !complete || !definitions_consistent {
            coverage.partial(
                &sources::QUERY_COMPILATION,
                culprit_model::message!("provider.mssql.compilation.identity_unverified"),
            );
        }
        CompilationRead { signals, snapshot, coverage }
    }
}

fn bind_compilation_statements(compilations: &mut [Compilation], participants: &[QueryParticipant<'_>]) -> bool {
    let mut complete = true;
    for compilation in compilations {
        let identity = compilation.identity.clone();
        let definitions = participants
            .iter()
            .filter(|participant| {
                participant.kind == Some(WorkloadKind::IntervalHistory) && participant.identity == Some(&identity)
            })
            .map(|participant| participant.compilation_statement);
        complete &= crate::query_store::reads::statement::bind_statement(compilation, definitions);
    }
    complete
}

/// Compilation history keeps its own lifetime even when runtime costs are unavailable.
fn clear_compilations(participants: &mut [QueryParticipant<'_>]) {
    for participant in
        participants.iter_mut().filter(|participant| participant.kind == Some(WorkloadKind::IntervalHistory))
    {
        let q = &mut participant.query;
        let mut costs = q.costs.take().unwrap_or_default();
        costs.measurements.plan_ms = None;
        costs.measurements.plans = None;
        costs.compile_history = None;
        q.costs = (!costs.is_empty()).then_some(costs);
    }
}

/// Compilation history keeps its own lifetime; only the original native definition can authorize its SQL link.
fn attach_compilations(
    participants: &mut [QueryParticipant<'_>],
    compilations: Vec<Compilation>,
    window_minutes: u32,
) -> bool {
    let compiles = compilations.into_iter().map(|row| (row.identity.query_id.clone(), row)).collect::<HashMap<_, _>>();
    let mut complete = true;
    for participant in
        participants.iter_mut().filter(|participant| participant.kind == Some(WorkloadKind::IntervalHistory))
    {
        let q = &mut participant.query;
        if let Some(c) = compiles.get(&q.id)
            && participant.identity == Some(&c.identity)
        {
            let mut costs = q.costs.take().unwrap_or_default();
            let within_window = c.within_window(window_minutes);
            costs.compile_history = Some(c.history(window_minutes));
            if within_window && participant.runtime_scope == QueryStoreScope::Local {
                costs.measurements.plan_ms = Some(c.total_ms());
                costs.measurements.plans = Some(c.count as f64);
            }
            q.costs = Some(costs);
        } else {
            complete = false;
        }
    }
    complete
}

/// Active user triggers and partition range bounds per table (best-effort catalog reads).
pub async fn attach_table_metadata(
    client: &mut impl SqlServerSession,
    tables: &mut [ProjectedTable],
    coverage: &mut Coverage,
) {
    let positions: HashMap<_, _> = tables
        .iter()
        .enumerate()
        .map(|(index, table)| ((table.row.schema.clone(), table.row.name.clone()), index))
        .collect();
    let result = crate::catalog::reads::triggers::application(client).await;
    if let Err(error) = &result {
        coverage.partly_failed(&sources::TABLES, error, sources::TRIGGERS.needs);
    }
    if let Some(triggers) = coverage.read_rows(&sources::TRIGGERS, result) {
        let mut incomplete = false;
        for trigger in triggers {
            incomplete |= !trigger.event_metadata_complete();
            let Some(option) = trigger.table_storage_option() else {
                incomplete = true;
                continue;
            };
            if let Some(index) = positions.get(&(trigger.parent_schema, trigger.parent_name)) {
                tables[*index].row.storage.get_or_insert_with(Default::default).options.push(option);
            } else {
                incomplete = true;
            }
        }
        if incomplete {
            let error = crate::catalog::visibility::unavailable();
            coverage.partly_failed(&sources::TRIGGERS, &error, sources::TRIGGERS.needs);
            coverage.partly_failed(&sources::TABLES, &error, sources::TRIGGERS.needs);
        }
    }
    let result = crate::catalog::reads::partitions::application(client).await;
    if let Err(error) = &result {
        coverage.partly_failed(&sources::TABLES, error, sources::PARTITIONS.needs);
    }
    let Some(boundaries) = coverage.read_rows(&sources::PARTITIONS, result) else { return };
    let mut incomplete = false;
    for boundary in boundaries {
        let Some(option) = boundary.application_bound() else { continue };
        let table = &boundary.definition;
        if let Some(index) = positions.get(&(table.schema.clone(), table.table_name.clone())) {
            tables[*index].row.storage.get_or_insert_with(Default::default).options.push(option);
        } else {
            incomplete = true;
        }
    }
    if incomplete {
        let error = crate::catalog::visibility::unavailable();
        coverage.partly_failed(&sources::PARTITIONS, &error, sources::PARTITIONS.needs);
        coverage.partly_failed(&sources::TABLES, &error, sources::PARTITIONS.needs);
    }
}

// ── per server ─────────────────────────────────────────────────────────────────────────────────────

async fn files(
    sessions: &impl crate::scan::ScanSessions,
    azure: bool,
) -> culprit_model::Result<Vec<culprit_model::resources::FileIo>> {
    let mut reader = sessions.open(culprit_protocol::CollectionBudget::default());
    let selection = if azure {
        crate::resources::reads::storage_io::Selection::Database
    } else {
        crate::resources::reads::storage_io::Selection::DatabaseAndSharedTempdb
    };
    let rows = crate::resources::reads::storage_io::read(&mut reader, selection, 10_000).await;
    crate::session::finish(&mut reader, rows).await.map(|rows| crate::resources::reads::storage_io::display(&rows))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod read_tests;

#[cfg(test)]
mod compilation_tests;

#[cfg(test)]
mod signals_tests;
