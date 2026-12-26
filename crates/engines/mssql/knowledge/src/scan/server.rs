//! Server readings retain source-specific failures alongside the data that did arrive.
use super::{
    ScanSessions,
    areas::{cache_summary, pressure, request_memory, resource_counters, settings},
    coverage::server_state_unreadable,
};
use crate::{
    catalog::database_properties::DatabasePropertiesRead, plan_cache::reads::advice, probe::Probe,
    query_store::reads::tuning, resources::scan_pressure::PressureReadings, session::SqlServerSession, sources,
};
use culprit_model::{Coverage, catalog::Setting, snapshot_options::SnapshotOptions};

#[derive(Default)]
pub struct ServerRead {
    pub(super) pressure: Option<PressureReadings>,
    pub(super) cleanup: crate::cleanup::capture::ScanCleanup,
    pub(super) compiler_gateways: Option<Vec<crate::request_work::compiler::GatewaySample>>,
    pub(super) query_families: Vec<culprit_model::workload::QueryFamily>,
    pub(super) plan_cache: Option<crate::plan_cache::PlanCacheUse>,
    pub(super) tuning: Option<crate::workload_advice::TuningAdvice>,
    pub(super) waits: Vec<culprit_model::waits::WaitStat>,
    pub(super) settings: Vec<Setting>,
    pub(super) database_properties: Option<Box<DatabasePropertiesRead>>,
    pub(super) outcome: Coverage,
}

pub(super) async fn collect(
    client: &mut impl SqlServerSession,
    sessions: &impl ScanSessions,
    probe: &Probe,
    options: &SnapshotOptions,
) -> ServerRead {
    let mut part = ServerRead::default();
    let dmv = probe.can_read_dmvs();
    if dmv {
        let collected = pressure::collect(sessions, probe).await;
        part.outcome.merge(collected.coverage);
        part.waits = collected.waits;
        part.pressure = Some(collected.pressure);
        part.cleanup = collected.cleanup;
        part.compiler_gateways = collected.compiler_gateways;
    } else {
        server_state_unreadable(&mut part.outcome, probe);
    }
    let shared = resource_counters::collect(sessions, probe, options.collect_shared_resources).await;
    part.outcome.merge(shared.coverage);
    if let Some(read) = shared.instance_resources {
        part.pressure.get_or_insert_with(Default::default).instance_resources = Some(read);
    }
    if let Some(counters) = shared.counters {
        part.pressure
            .get_or_insert_with(Default::default)
            .resource_counters
            .get_or_insert_with(Vec::new)
            .extend(counters);
    }
    let (request_memory, request_coverage) = request_memory::collect(sessions, options.collect_request_memory).await;
    part.outcome.merge(request_coverage);
    if let Some(grants) = request_memory {
        part.pressure.get_or_insert_with(Default::default).request_memory = Some(grants);
    }
    if dmv {
        part.read_tuning(client, sessions, probe, options).await;
    }
    let settings = settings::collect(
        sessions,
        super::target(sessions, probe),
        probe.is_azure_sql_database(),
        &probe.query_store,
        &mut part.outcome,
        &probe.grant_hint(),
    )
    .await;
    part.settings = settings.settings;
    part.database_properties = settings.database_properties;
    part
}

impl ServerRead {
    async fn read_tuning(
        &mut self,
        client: &mut impl SqlServerSession,
        sessions: &impl ScanSessions,
        probe: &Probe,
        options: &SnapshotOptions,
    ) {
        // The index advisor and tuning checks: each adds detail, and a failure is a note.
        let out = &mut self.outcome;
        let query_store = probe.query_store_readable();
        let mut reader = sessions.query_store();
        let families =
            advice::query_families(client, options.window_in_minutes(), query_store.then_some(&mut reader)).await;
        if let Some(read) = out.read(&sources::QUERY_FAMILIES, families) {
            out.completed(&sources::QUERY_FAMILIES, read.families.len());
            if let Some(reason) = read.left_out {
                out.partial(&sources::QUERY_FAMILIES, reason);
            }
            if let Some(error) = read.cache_failure {
                out.partly_failed(&sources::QUERY_FAMILIES, &error, sources::QUERY_FAMILIES.needs);
            }
            self.query_families = read.families;
        }
        self.plan_cache = cache_summary::collect(sessions, probe, out).await;
        let tuning = tuning::read(&mut reader).await;
        let shutdown = reader.close().await;
        self.tuning = tuning.finish(out, &probe.grant_hint(), shutdown, query_store);
    }
}
