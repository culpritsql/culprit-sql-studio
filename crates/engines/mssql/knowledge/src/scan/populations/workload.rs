//! Acquire Query Store and fall back only after the original source has settled.
use crate::{
    probe::Probe,
    query_store::reads::{reader::Reader, statement::CompilationStatement, window_sql::WindowVerification, workload},
    scan::{
        ScanSessions,
        coverage::{not_asked, query_store_account, unparsed_plans},
        signals,
    },
    scan_workload::Workload,
    session::{SqlServerSession, stops_remaining_reads},
    sources,
};
use culprit_model::{Capability, Coverage, Result, snapshot_options::SnapshotOptions};

#[derive(Clone, Default)]
pub struct WorkloadPart {
    pub database: Option<crate::database_identity::DatabaseAuthority>,
    pub workload: Option<Workload>,
    pub(super) query_identities: std::collections::HashMap<String, culprit_model::NativeQueryIdentity>,
    pub(super) compilation_statements: std::collections::HashMap<String, CompilationStatement>,
    pub(super) waits: Vec<culprit_model::waits::WaitStat>,
    pub outcome: Coverage,
    pub(super) catalog: Option<culprit_model::workload::RuntimePopulationCatalog>,
    pub(super) configured_log_rates: Option<Result<Box<crate::resources::log_rates::ConfiguredLogRateRead>>>,
}

impl WorkloadPart {
    pub fn accept(&mut self, source: &culprit_model::Source, capability: Capability, result: workload::WorkloadResult) {
        self.outcome.merge(result.coverage);
        self.outcome.completed(source, result.workload.queries.len());
        self.outcome.delivered(capability);
        if result.plans_parsed > 0 {
            self.outcome.delivered(Capability::QueryPlans);
        }
        if result.plan_errors > 0 {
            self.outcome.note("plans", unparsed_plans(result.plan_errors));
        }
        if !result.waits.is_empty() {
            self.outcome.delivered(Capability::WaitStats);
        }
        self.database = result.database;
        self.waits = result.waits;
        self.query_identities = result.query_identities;
        self.compilation_statements = result.compilation_statements;
        self.workload = Some(result.workload);
    }
}

pub async fn collect_workload<R: SqlServerSession>(
    sessions: &impl ScanSessions,
    probe: &Probe,
    options: &SnapshotOptions,
    open_query_store: impl FnOnce() -> Reader<R>,
) -> Result<(WorkloadPart, signals::CompilationRead)> {
    let (host, port) = sessions.endpoint();
    let mut part = WorkloadPart::default();
    query_store_account(&mut part.outcome, probe);

    if probe.query_store_readable() {
        let grant = || probe.grant_hint();
        let mut reader = open_query_store();
        if probe.is_azure_sql_database() {
            reader.request_configured_log_rates()?;
        }
        let result = workload::read_query_store(&mut reader, options).await;
        part.catalog = reader.population_catalog().cloned();
        let mut stop_followup = result.as_ref().err().is_some_and(stops_remaining_reads);
        let mut pending = None;
        let mut failed_compilation = signals::CompilationRead::default();
        if let Some(result) = part.outcome.read(
            &sources::QUERY_STORE,
            result.map_err(|error| {
                if error.code == culprit_model::ErrorCode::PermissionDenied { error.with_hint(grant()) } else { error }
            }),
        ) {
            part.accept(&sources::QUERY_STORE, Capability::IntervalHistory, result);
            let participants = part.participants();
            if !participants.is_empty() {
                pending = Some(signals::read_compilations(&mut reader, &participants).await);
            }
            drop(participants);
            match workload::finish_query_store(&mut reader, &mut part.outcome, options.window_in_minutes()).await {
                Ok(window) => part.finish_window(&window, WindowVerification::Unchanged, reader.population_catalog()),
                Err(error) => {
                    stop_followup = true;
                    part = super::failed_part(&error, part.catalog.clone());
                    failed_compilation = signals::CompilationRead::failed(&error);
                    pending = None;
                }
            }
        }
        let shutdown = reader.close().await;
        if shutdown == culprit_protocol::SourceShutdown::Unconfirmed {
            return Err(culprit_protocol::CollectionStop::CancellationUnconfirmed.error());
        }
        part.configured_log_rates =
            reader.configured_log_rates(shutdown, host, port).map(|read| read.map(Box::new)).transpose();
        if let Some(pending) = pending {
            let compilation = pending.finish(
                options.window_in_minutes(),
                &mut part.participants(),
                culprit_protocol::SourceShutdown::Quiescent,
                reader.compilation_context(host, port),
            );
            return Ok((part, compilation));
        }
        if stop_followup || part.workload.is_some() {
            return Ok((part, failed_compilation));
        }
    }
    if options.workload_population.is_some() {
        return Ok((part, Default::default()));
    }
    collect_plan_cache(sessions, probe, options, part).await.map(|part| (part, Default::default()))
}

pub(super) async fn collect_plan_cache(
    sessions: &impl ScanSessions,
    probe: &Probe,
    options: &SnapshotOptions,
    mut part: WorkloadPart,
) -> Result<WorkloadPart> {
    let dmv = probe.can_read_dmvs();
    if !dmv {
        not_asked(&mut part.outcome, probe, &sources::PLAN_CACHE);
        return Ok(part);
    }
    let mut client = sessions.application();
    let plan_cache = workload::from_plan_cache(
        &mut client,
        options,
        probe.capabilities.edition.supports_catalog(),
        &crate::scan::application_budget(),
    )
    .await;
    let plan_cache = crate::session::finish(&mut client, plan_cache).await;
    if plan_cache.as_ref().err().is_some_and(|error| {
        culprit_protocol::CollectionStop::from_error(error) == culprit_protocol::CollectionStop::CancellationUnconfirmed
    }) {
        return Err(culprit_protocol::CollectionStop::CancellationUnconfirmed.error());
    }
    if let Some(result) = part.outcome.read(
        &sources::PLAN_CACHE,
        plan_cache.map_err(|error| {
            if error.code == culprit_model::ErrorCode::PermissionDenied {
                error.with_hint(probe.grant_hint())
            } else {
                error
            }
        }),
    ) {
        part.accept(&sources::PLAN_CACHE, Capability::PlanCache, result);
    }
    Ok(part)
}
