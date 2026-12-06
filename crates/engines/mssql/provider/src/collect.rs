//! Snapshot orchestration: collect independent sources concurrently and account for their coverage once.

use culprit_core::engine_ids;
use std::future::Future;
use std::time::Instant;

use culprit_core::{
    Capability, ColumnInfo, Coverage, ForeignKey, IndexStat, MeasurementScope, MissingCapability, MissingIndex,
    Observation, ObservationBody, PopulationAcquisition, ResourceSample, Result, Setting, SnapshotAcquisition,
    SnapshotOptions, StatisticsInfo, TableStat, UtcInstant, WaitStat, Workload,
    facts::MssqlFact,
    source_id,
    telemetry::{DATABASE_PROPERTIES_SOURCE, DatabasePropertiesRead, MSSQL_AGENT_JOBS_SOURCE},
};

use crate::{
    MssqlProvider, advice, operations, pressure,
    probe::{self, Probe, QueryStoreProbe},
    read::{NativeRead, ReadSession},
    resources, signals, sources, workload,
};
mod evidence;
mod populations;
use evidence::ScanEvidence;

/// What a part of the scan's sources could read: the shared account every provider keeps (`culprit_core::Coverage`).
type Outcome = Coverage;

#[derive(Clone, Default)]
struct WorkloadPart {
    database: Option<culprit_mssql_knowledge::database_identity::DatabaseAuthority>,
    workload: Option<Workload>,
    query_identities: std::collections::HashMap<String, culprit_core::telemetry::NativeQueryIdentity>,
    compilation_statements: std::collections::HashMap<String, crate::query_store::costs::CompilationStatement>,
    waits: Vec<WaitStat>,
    outcome: Outcome,
    catalog: Option<culprit_core::RuntimePopulationCatalog>,
    configured_log_rates: Option<Result<Box<culprit_mssql_knowledge::resources::log_rates::ConfiguredLogRateRead>>>,
}

impl WorkloadPart {
    fn accept(&mut self, source: &culprit_core::Source, capability: Capability, result: workload::WorkloadResult) {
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

#[derive(Default)]
struct SchemaPart {
    indexed_views: Option<Box<culprit_core::telemetry::MssqlIndexedViewCatalog>>,
    tables: Vec<TableStat>,
    indexes: Vec<IndexStat>,
    columns: Vec<ColumnInfo>,
    foreign_keys: Vec<ForeignKey>,
    statistics: Vec<StatisticsInfo>,
    missing_indexes: Vec<MissingIndex>,
    constraints: Vec<culprit_core::ConstraintIssue>,
    outcome: Outcome,
}

#[derive(Default)]
struct MiscPart {
    pressure: Option<culprit_core::Pressure>,
    cleanup: Vec<culprit_core::telemetry::CleanupSnapshot>,
    compiler_admission: Option<culprit_core::telemetry::CompilerAdmissionSnapshot>,
    query_families: Vec<culprit_core::QueryFamily>,
    plan_cache: Option<culprit_core::PlanCacheUse>,
    tuning: Option<culprit_core::TuningAdvice>,
    waits: Vec<WaitStat>,
    settings: Vec<Setting>,
    database_properties: Option<Box<culprit_core::telemetry::DatabasePropertiesRead>>,
    outcome: Outcome,
}

#[derive(Default)]
struct ResourcePart {
    samples: Vec<ResourceSample>,
    signals: Vec<culprit_core::Signal>,
    outcome: Outcome,
}
fn resource_part(result: Result<Vec<resources::Sample>>, include_pressure: bool, grant: &str) -> ResourcePart {
    let mut part = ResourcePart::default();
    let result = result.map_err(|error| {
        if error.code == culprit_core::ErrorCode::PermissionDenied { error.with_hint(grant.to_owned()) } else { error }
    });
    if include_pressure {
        part.outcome.read(&sources::RESOURCE_USE, result.as_ref().map(|_| ()).map_err(Clone::clone));
    }
    if let Some(samples) = part.outcome.read(&sources::RESOURCES, result) {
        part.outcome.completed(&sources::RESOURCES, samples.len());
        part.outcome.delivered(Capability::ResourceUsage);
        if include_pressure {
            part.signals = pressure::resource_signals(&resources::Summary::from_samples(&samples));
        }
        part.samples = samples.iter().map(resources::Sample::snapshot).collect();
    }
    part
}
async fn collect_resources(provider: &MssqlProvider, probe: &Probe) -> ResourcePart {
    if !probe.is_azure_sql_database() {
        return ResourcePart::default();
    }
    resource_part(resources::snapshot(provider.pool.clone()).await, probe.can_read_dmvs(), &probe.grant_hint())
}

/// A readable options row allows the workload read to establish its own coverage.
pub(crate) fn query_store_account(outcome: &mut Outcome, probe: &Probe) {
    match &probe.query_store {
        QueryStoreProbe::UnsupportedVersion => {
            outcome.not_applicable(
                &sources::QUERY_STORE,
                culprit_core::message!("provider.mssql.capability.query_store_requires"),
            );
            outcome.lacking(
                Capability::QueryStore,
                culprit_core::message!("provider.mssql.capability.query_store_missing"),
                None,
            );
        }
        QueryStoreProbe::Failed(error) => {
            if error.code == culprit_core::ErrorCode::PermissionDenied {
                outcome.source_failed(&sources::QUERY_STORE, &error.clone().with_hint(probe.grant_hint()));
            } else {
                outcome.source_failed(&sources::QUERY_STORE, error);
            }
        }
        QueryStoreProbe::Present(qs) if !qs.readable() => {
            outcome.recorded_message(
                &sources::QUERY_STORE,
                culprit_core::SourceState::Unavailable,
                qs.unavailable_message(),
            );
            outcome.missing_capability(MissingCapability::sql(
                Capability::QueryStore,
                qs.limited_history_message(),
                "ALTER DATABASE CURRENT SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE);",
            ));
        }
        QueryStoreProbe::Present(_) => {}
    }
}

/// Query Store plans whose XML couldn't be read.
pub(crate) fn unparsed_plans(count: usize) -> culprit_core::i18n::Message {
    culprit_core::message!(
        "provider.mssql.note.unparsed_plans",
        n = count,
        count = culprit_core::i18n::MessageValue::Digits(count.to_string())
    )
}

/// This login can't read the plan cache either.
pub(crate) fn plan_cache_unreadable(outcome: &mut Outcome, probe: &Probe) {
    let missing = probe.missing_dmv_capability(
        Capability::PlanCache,
        culprit_core::message!("provider.mssql.capability.plan_cache_unreadable"),
    );
    outcome.recorded_message(
        &sources::PLAN_CACHE,
        culprit_core::SourceState::Unavailable,
        missing.reason.clone().into(),
    );
    outcome.missing_capability(missing);
}

/// Index usage counters this login can't read.
pub(crate) fn index_usage_unreadable(outcome: &mut Outcome, probe: &Probe) {
    outcome.missing_capability(probe.missing_dmv_capability(
        Capability::IndexUsage,
        culprit_core::message!("provider.mssql.capability.index_usage_unreadable"),
    ));
}

/// What the server state views would have delivered, without the permission to read them.
pub(crate) fn server_state_unreadable(outcome: &mut Outcome, probe: &Probe) {
    for capability in [Capability::MissingIndexes, Capability::WaitStats] {
        outcome.missing_capability(
            probe.missing_dmv_capability(
                capability,
                culprit_core::message!("provider.mssql.capability.no_server_state"),
            ),
        );
    }
}

async fn collect_workload<R: NativeRead>(
    provider: &MssqlProvider,
    probe: &Probe,
    options: &SnapshotOptions,
    open_query_store: impl FnOnce() -> crate::query_store::Reader<R>,
) -> Result<(WorkloadPart, signals::CompilationRead)> {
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
        let mut stop_followup = result.as_ref().err().is_some_and(crate::read::stops_remaining_reads);
        let mut pending = None;
        let mut failed_compilation = signals::CompilationRead::default();
        if let Some(result) = part.outcome.read(
            &sources::QUERY_STORE,
            result.map_err(|error| {
                if error.code == culprit_core::ErrorCode::PermissionDenied { error.with_hint(grant()) } else { error }
            }),
        ) {
            part.accept(&sources::QUERY_STORE, Capability::QueryStore, result);
            let participants = part.participants();
            if !participants.is_empty() {
                pending = Some(signals::read_compilations(&mut reader, &participants).await);
            }
            drop(participants);
            match workload::finish_query_store(&mut reader, &mut part.outcome, options.window_in_minutes()).await {
                Ok(window) => part.finish_window(
                    &window,
                    crate::query_store::window_sql::WindowVerification::Unchanged,
                    reader.population_catalog(),
                ),
                Err(error) => {
                    stop_followup = true;
                    part = populations::failed_part(&error, part.catalog.clone());
                    failed_compilation = signals::CompilationRead::failed(&error);
                    pending = None;
                }
            }
        }
        let shutdown = reader.close().await;
        if shutdown == culprit_core::telemetry::SourceShutdown::Unconfirmed {
            return Err(culprit_core::telemetry::CollectionStop::CancellationUnconfirmed.error());
        }
        part.configured_log_rates = reader
            .configured_log_rates(shutdown, &provider.endpoint_host, provider.endpoint_port)
            .map(|read| read.map(Box::new))
            .transpose();
        if let Some(pending) = pending {
            let compilation = pending.finish(
                options.window_in_minutes(),
                &mut part.participants(),
                culprit_core::telemetry::SourceShutdown::Quiescent,
                reader.compilation_context(&provider.endpoint_host, provider.endpoint_port),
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
    collect_plan_cache(provider, probe, options, part).await.map(|part| (part, Default::default()))
}

async fn collect_plan_cache(
    provider: &MssqlProvider,
    probe: &Probe,
    options: &SnapshotOptions,
    mut part: WorkloadPart,
) -> Result<WorkloadPart> {
    let dmv = probe.can_read_dmvs();
    if !dmv {
        plan_cache_unreadable(&mut part.outcome, probe);
        return Ok(part);
    }
    let mut client = ReadSession::application(provider.pool.clone());
    let plan_cache = workload::from_plan_cache(&mut client, options, probe.supports_current_type_schema()).await;
    let plan_cache = client.finish(plan_cache).await;
    if plan_cache.as_ref().err().is_some_and(|error| {
        culprit_core::telemetry::CollectionStop::from_error(error)
            == culprit_core::telemetry::CollectionStop::CancellationUnconfirmed
    }) {
        return Err(culprit_core::telemetry::CollectionStop::CancellationUnconfirmed.error());
    }
    if let Some(result) = part.outcome.read(
        &sources::PLAN_CACHE,
        plan_cache.map_err(|error| {
            if error.code == culprit_core::ErrorCode::PermissionDenied {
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

/// Returns `Some(created)` only when database creation is strictly newer than the measured server start.
fn created_since_server_start(started_at: Option<&str>, created: String) -> Result<Option<String>> {
    let created_at = chrono::DateTime::parse_from_rfc3339(&created).map_err(|_| crate::read::invalid_data())?;
    let started_at = started_at
        .and_then(|time| chrono::DateTime::parse_from_rfc3339(time).ok())
        .ok_or_else(crate::read::invalid_data)?;
    Ok((created_at.timestamp() > started_at.timestamp()).then_some(created))
}

/// The latest this database's index usage counters may have started, when later than the server's start (the age every
/// counter has otherwise): a database restored or created since then starts its counters with it (sys.databases'
/// create_date), and one with AUTO_CLOSE on starts them again each time it opens, so as far as anyone knows, now.
async fn usage_counted_since(client: &mut impl NativeRead, probe: &Probe) -> Result<Option<String>> {
    use crate::read::{boolean, text};
    let r = crate::read::one(
        client,
        &crate::database_identity::catalog::bind(&format!(
            "SELECT is_auto_close_on AS auto_close, CONVERT(varchar(19), DATEADD(minute, DATEDIFF(minute, GETDATE(), GETUTCDATE()), create_date), 126) + 'Z' AS created FROM sys.databases WHERE {}",
            crate::database_identity::catalog::predicate("")
        )),
    )
    .await?;
    if boolean(&r, "auto_close")? {
        return Ok(Some(chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()));
    }
    created_since_server_start(probe.started_at.as_deref(), text(&r, "created")?)
}

async fn collect_index_usage_lifetime(
    client: &mut impl NativeRead,
    probe: &Probe,
    indexes: &mut [IndexStat],
    outcome: &mut Outcome,
) {
    let since = match usage_counted_since(client, probe).await {
        Ok(since) => since,
        Err(_) => {
            outcome.note(sources::INDEXES.name, culprit_core::message!("provider.mssql.index_usage.lifetime_unknown"));
            None
        }
    };
    indexes.iter_mut().for_each(|index| index.counters_since = since.clone());
}

async fn collect_schema(client: &mut impl NativeRead, probe: &Probe) -> SchemaPart {
    let mut part = SchemaPart::default();
    let dmv = probe.can_read_dmvs();
    let grant = || probe.grant_hint();
    let out = &mut part.outcome;
    let mut catalog_complete = probe.can_view_definition == Some(true);
    let mut indexed_views = Vec::new();
    let mut retained_index_rows = None;
    let mut parent_prefix_complete = false;
    if let Some(read) = sources::read(out, &sources::TABLES, crate::tables::application(client, dmv).await, grant) {
        out.completed(&sources::TABLES, read.tables.len());
        catalog_complete &= read.complete_scope;
        part.tables = read.tables;
        out.delivered(Capability::TableStats);
    }
    if let Some(read) = sources::read(out, &sources::INDEXES, crate::indexes::application(client, dmv).await, grant) {
        out.completed(&sources::INDEXES, read.retained_index_rows);
        if !read.parent_prefix_complete {
            out.partial(&sources::INDEXES, culprit_core::message!("provider.mssql.indexed_views.parent_prefix"));
        }
        retained_index_rows = Some(read.retained_index_rows as u32);
        parent_prefix_complete = read.parent_prefix_complete;
        indexed_views = read.indexed_views;
        part.indexes = read.table_indexes;
        if read.with_usage {
            collect_index_usage_lifetime(client, probe, &mut part.indexes, out).await;
            out.delivered(Capability::IndexUsage);
        } else {
            index_usage_unreadable(out, probe);
        }
    }
    part.columns = sources::read_rows(out, &sources::COLUMNS, crate::columns::application(client).await, grant)
        .unwrap_or_default();
    part.foreign_keys =
        sources::read_rows(out, &sources::FOREIGN_KEYS, crate::foreign_keys::application(client).await, grant)
            .unwrap_or_default();
    part.constraints = sources::read_rows(out, &sources::CONSTRAINTS, crate::constraints::read(client).await, grant)
        .unwrap_or_default();
    if let Some(read) = sources::read(out, &sources::STATISTICS, crate::statistics::application(client).await, grant) {
        out.completed(&sources::STATISTICS, read.statistics.len());
        if !read.properties_complete {
            out.partial(&sources::STATISTICS, culprit_core::message!("provider.mssql.statistics.partial_properties"));
        }
        part.statistics = read.statistics;
        out.delivered(Capability::Statistics);
    }
    if dmv {
        let missing = crate::missing_indexes::application(client).await;
        if let Some(read) = sources::read(out, &sources::MISSING_INDEXES, missing, grant) {
            out.completed(&sources::MISSING_INDEXES, read.indexes.len());
            if let Some(error) = read.query_link_failure {
                out.source_failed(&sources::MISSING_INDEXES, &error);
            }
            part.missing_indexes = read.indexes;
            out.delivered(Capability::MissingIndexes);
        }
    }
    match crate::catalog_visibility::complete(client).await {
        Ok(complete) => catalog_complete &= complete,
        Err(error) => out.sources_failed(sources::SCHEMA, &error),
    }
    if !catalog_complete {
        let reason = if probe.can_view_definition.is_none() {
            probe::permission_unknown("VIEW DEFINITION")
        } else {
            culprit_core::message!("provider.mssql.catalog.partial_metadata")
        };
        restrict_catalog_scope(out, reason);
    }
    part.indexed_views =
        out.outcomes().into_iter().find(|source| source.source == sources::INDEXES.name).map(|source| {
            Box::new(culprit_core::telemetry::MssqlIndexedViewCatalog {
                parent_prefix_complete: parent_prefix_complete
                    && catalog_complete
                    && matches!(source.state, culprit_core::SourceState::Collected | culprit_core::SourceState::Empty),
                source,
                retained_index_rows,
                indexes: indexed_views,
            })
        });
    part
}

fn restrict_catalog_scope(outcome: &mut Outcome, reason: culprit_core::i18n::Message) {
    let collected = outcome.outcomes();
    let mut restricted = false;
    for source in sources::SCHEMA {
        if collected.iter().any(|result| {
            result.source == source.name
                && matches!(result.state, culprit_core::SourceState::Collected | culprit_core::SourceState::Empty)
        }) {
            outcome.recorded_message(source, culprit_core::SourceState::Partial, reason.clone());
            restricted = true;
        }
    }
    if restricted {
        outcome.note(culprit_core::source_id::CATALOG, reason);
    }
}

async fn collect_misc(
    client: &mut impl NativeRead,
    provider: &MssqlProvider,
    probe: &Probe,
    options: &SnapshotOptions,
) -> MiscPart {
    let mut part = MiscPart::default();
    let dmv = probe.can_read_dmvs();
    let grant = || probe.grant_hint();
    if dmv {
        let collected = pressure::collect(provider.pool.clone(), probe).await;
        part.outcome.merge(collected.coverage);
        part.waits = collected.waits;
        part.pressure = Some(collected.pressure);
        part.cleanup = collected.cleanup;
        part.compiler_admission = collected.compiler_admission;
    } else {
        server_state_unreadable(&mut part.outcome, probe);
    }
    let shared =
        crate::resource_counters::collect(provider.pool.clone(), probe, options.collect_shared_resources).await;
    part.outcome.merge(shared.coverage);
    if let Some(read) = shared.instance_resources {
        part.pressure.get_or_insert_with(Default::default).native.instance_resources = Some(read);
    }
    if let Some(counters) = shared.counters {
        part.pressure
            .get_or_insert_with(Default::default)
            .native
            .resource_counters
            .get_or_insert_with(Vec::new)
            .extend(counters);
    }
    let (request_memory, request_coverage) = crate::request_memory::collect(
        provider.pool.clone(),
        options.collect_request_memory,
        provider.endpoint_host.clone(),
        provider.endpoint_port,
    )
    .await;
    part.outcome.merge(request_coverage);
    if let Some(grants) = request_memory {
        part.pressure.get_or_insert_with(Default::default).native.request_memory = Some(grants);
    }
    if dmv {
        // The index advisor and tuning checks: each adds detail, and a failure is a note.
        let out = &mut part.outcome;
        let query_store = probe.query_store_readable();
        let mut reader = crate::query_store::Reader::open(provider.pool.clone());
        let families =
            advice::query_families(client, options.window_in_minutes(), query_store.then_some(&mut reader)).await;
        if let Some(read) = out.read(&sources::QUERY_FAMILIES, families) {
            out.completed(&sources::QUERY_FAMILIES, read.families.len());
            if let Some(error) = read.cache_failure {
                out.partial(&sources::QUERY_FAMILIES, error.message_source());
            }
            part.query_families = read.families;
        }
        part.plan_cache = crate::cache_summary::collect(provider.pool.clone(), probe, out).await;
        let tuning = crate::query_store::tuning::read(&mut reader).await;
        let shutdown = reader.close().await;
        part.tuning = tuning.finish(out, &probe.grant_hint(), shutdown, query_store);
    }
    let settings = crate::settings::collect(
        provider.pool.clone(),
        culprit_core::DatabaseIdentity::server(
            engine_ids::MSSQL,
            &probe.database,
            &provider.endpoint_host,
            provider.endpoint_port,
            None,
        )
        .into(),
        probe.is_azure_sql_database(),
        &probe.query_store,
        &mut part.outcome,
        &grant(),
    )
    .await;
    part.settings = settings.settings;
    part.database_properties = settings.database_properties;
    part
}

impl MssqlProvider {
    /// Runs `f` on its own pooled session so collector groups proceed concurrently.
    async fn on_session<T, F, Fut>(&self, f: F) -> Result<T>
    where
        F: FnOnce(ReadSession) -> Fut,
        Fut: Future<Output = (T, ReadSession)>,
    {
        let (value, mut reader) = f(ReadSession::application(self.pool.clone())).await;
        reader.finish(Ok(value)).await
    }
}

/// Independent source failures become coverage; unconfirmed native shutdown fails the scan.
pub(super) async fn snapshot(
    provider: &MssqlProvider,
    connection: &str,
    options: &SnapshotOptions,
) -> Result<SnapshotAcquisition> {
    let (shared, workloads) = Box::pin(acquire(provider, connection, options, false)).await?;
    SnapshotAcquisition::from_mssql(workloads.project_requested(*shared, options)?)
}

pub(super) async fn snapshot_populations(
    provider: &MssqlProvider,
    connection: &str,
    options: &SnapshotOptions,
) -> Result<PopulationAcquisition> {
    let (shared, workloads) = Box::pin(acquire(provider, connection, options, true)).await?;
    workloads.project(*shared, options)
}

async fn acquire(
    provider: &MssqlProvider,
    connection: &str,
    options: &SnapshotOptions,
    automatic: bool,
) -> Result<(Box<ScanEvidence>, populations::Workloads)> {
    // Selector syntax is source-owned and must fail before the probe opens any native session.
    if let Some(population) = &options.workload_population {
        crate::query_store::replicas::requested_group(population)?;
    }
    let started = Instant::now();
    let taken_at = chrono::Utc::now();
    let probe = provider.pool.observe(|c| Box::pin(probe::run(c))).await?;
    let probe_ref = &probe;

    let (workloads, schema_part, misc_part, resource_part) = tokio::join!(
        populations::collect(provider, probe_ref, options, automatic),
        provider.on_session(move |mut c| async move {
            let part = collect_schema(&mut c, probe_ref).await;
            (part, c)
        }),
        provider.on_session(move |mut c| async move {
            let part = collect_misc(&mut c, provider, probe_ref, options).await;
            (part, c)
        }),
        collect_resources(provider, probe_ref),
    );
    let mut workloads = workloads?;
    let mut schema_part = schema_part?;
    let mut misc_part = misc_part?;
    provider.pool.ensure_available()?;

    let mut outcome = Outcome::default();
    let (expected_have, expected_missing) = probe::expected_capabilities(&probe);
    for capability in [Capability::Showplan, Capability::Sessions] {
        if expected_have.contains(&capability) {
            outcome.delivered(capability);
        }
    }
    for m in expected_missing {
        if matches!(m.capability, Capability::Showplan | Capability::Sessions) {
            outcome.missing_capability(m);
        }
    }
    outcome.merge(schema_part.outcome);
    outcome.merge(misc_part.outcome);
    outcome.merge(resource_part.outcome);
    if probe.is_azure_sql_database() {
        match workloads.take_configured_log_rates() {
            Some(Ok(read)) => {
                outcome.completed(&sources::CONFIGURED_LOG_RATES, 1);
                misc_part.pressure.get_or_insert_with(Default::default).native.configured_log_rates = Some(read);
            }
            Some(Err(error)) => outcome.source_failed(&sources::CONFIGURED_LOG_RATES, &error),
            None => outcome.recorded_message(
                &sources::CONFIGURED_LOG_RATES,
                culprit_core::SourceState::Unavailable,
                culprit_core::message!("view.configured_log_rates.unavailable"),
            ),
        }
    }
    if !resource_part.signals.is_empty() {
        misc_part.pressure.get_or_insert_with(Default::default).signals.extend(resource_part.signals);
    }
    let sources = outcome.outcomes();
    let (have, missing, notes) = outcome.finish();

    let mut scan = Box::new(ScanEvidence::new(
        taken_at.format("%Y%m%dT%H%M%SZ").to_string(),
        connection.to_owned(),
        provider.environment,
        UtcInstant::parse(&taken_at.format("%Y-%m-%dT%H:%M:%SZ").to_string())?,
        started.elapsed().as_secs_f64() * 1_000.0,
        probe::server_info(&probe, have, missing, provider.pool.engine()),
    ));
    scan.base.notes = notes;
    scan.base.sources = sources;
    if let Some(read) = schema_part.indexed_views {
        scan.record(source_id::INDEXES, MeasurementScope::Database, MssqlFact::IndexedViews(read));
    }
    scan.native.observations.push(Observation::database(
        source_id::INDEXES,
        ObservationBody::IndexUsageScope(culprit_core::operations::IndexUsageScope::ConnectedMember),
    ));
    for read in misc_part.cleanup {
        scan.record(read.source.clone(), MeasurementScope::Database, MssqlFact::Cleanup(Box::new(read)));
    }
    if let Some(read) = misc_part.compiler_admission {
        scan.record(
            source_id::COMPILATION_GATEWAYS,
            MeasurementScope::Server,
            MssqlFact::CompilerAdmission(Box::new(read)),
        );
    }
    let mut client = ReadSession::application(provider.pool.clone());
    let compilation = workloads.take_compilation();
    let mut participants = workloads.participants();
    let signals = signals::collect(
        &mut client,
        provider,
        &probe,
        &mut participants,
        compilation,
        signals::SignalInputs {
            tables: &mut schema_part.tables,
            indexes: &mut schema_part.indexes,
            settings: &mut misc_part.settings,
            pressure: &mut misc_part.pressure,
        },
    )
    .await;
    drop(participants);
    let posture = collect_posture(&mut client, &probe, misc_part.database_properties.as_deref()).await;
    if client.close().await == culprit_core::telemetry::SourceShutdown::Unconfirmed {
        return Err(culprit_core::telemetry::CollectionStop::CancellationUnconfirmed.error());
    }
    if let Some(read) = misc_part.database_properties {
        scan.record(DATABASE_PROPERTIES_SOURCE, MeasurementScope::Database, MssqlFact::DatabasePropertiesRead(read));
    }
    if let Some(compilation) = signals.compilation {
        scan.record(
            source_id::QUERY_COMPILATION,
            MeasurementScope::Database,
            MssqlFact::QueryCompilation(Box::new(compilation)),
        );
    }
    if let Some(posture) = posture {
        scan.native
            .observations
            .push(Observation::database(culprit_core::POSTURE_SOURCE, ObservationBody::Posture(Box::new(posture))));
    }
    scan.base.tables = scan.native.record_tables(schema_part.tables);
    scan.base.indexes = scan.native.record_indexes(schema_part.indexes);
    scan.base.columns = schema_part.columns;
    scan.base.foreign_keys = schema_part.foreign_keys;
    scan.base.missing_indexes = schema_part.missing_indexes;
    scan.base.statistics = schema_part.statistics;
    scan.base.constraints = schema_part.constraints;
    scan.base.waits = scan.native.record_waits(misc_part.waits);
    scan.base.resources = scan.native.record_resources(resource_part.samples);
    scan.base.settings = misc_part.settings;
    if let Some(pressure) = misc_part.pressure {
        scan.base.pressure = Some(pressure.base);
        scan.native.pressure = Some(pressure.native);
    }
    scan.base.query_families = misc_part.query_families;
    scan.native.plan_cache = misc_part.plan_cache;
    scan.native.tuning = misc_part.tuning;
    for coverage in signals.coverage {
        scan.apply_coverage(coverage);
    }
    let operations = operations::collect(
        provider.pool.clone(),
        &probe,
        culprit_core::DatabaseIdentity::server(
            engine_ids::MSSQL,
            &probe.database,
            &provider.endpoint_host,
            provider.endpoint_port,
            None,
        )
        .into(),
        &scan.base.server,
        scan.base.identity.as_ref(),
    )
    .await;
    scan.native.observations.extend(operations.observations);
    scan.native.suspect_pages = operations.suspect_pages;
    scan.apply_coverage(operations.coverage);
    let (memory_failures, coverage) =
        crate::memory_failures::collect(provider.pool.clone(), options.collect_memory_failures, probe.engine_edition)
            .await;
    if let Some(read) = memory_failures {
        scan.record(read.source.clone(), read.scope, MssqlFact::MemoryFailures(Box::new(read)));
    }
    scan.apply_coverage(coverage);
    let (page_waits, coverage) = crate::page_waits::collect(
        provider.pool.clone(),
        options.collect_page_wait_targets,
        options.collect_shared_resources,
        provider.endpoint_host.clone(),
        provider.endpoint_port,
    )
    .await;
    if let Some(read) = page_waits {
        scan.record(source_id::PAGE_WAIT_TARGETS, MeasurementScope::Database, MssqlFact::PageWaits(Box::new(read)));
    }
    scan.apply_coverage(coverage);
    let (task_space, coverage) = crate::task_space::collect(
        provider.pool.clone(),
        options.collect_task_space,
        provider.endpoint_host.clone(),
        provider.endpoint_port,
    )
    .await;
    if let Some(read) = task_space {
        scan.record(source_id::TASK_SPACE, MeasurementScope::Server, MssqlFact::TaskSpaceRead(Box::new(read)));
    }
    scan.apply_coverage(coverage);
    if options.collect_native_failures {
        let (jobs, coverage) =
            crate::jobs::collect(provider.pool.clone(), &provider.endpoint_host, provider.endpoint_port).await;
        if let Some(snapshot) = jobs {
            scan.record(
                MSSQL_AGENT_JOBS_SOURCE,
                MeasurementScope::Server,
                MssqlFact::AgentJobs { snapshot: Box::new(snapshot), read_complete: true },
            );
        }
        scan.apply_coverage(coverage);
        let (events, coverage) =
            crate::native_failures::collect(provider.pool.clone(), &provider.endpoint_host, provider.endpoint_port)
                .await;
        if let Some(read) = events {
            scan.record(read.source.clone(), MeasurementScope::Server, MssqlFact::ExtendedEvents(Box::new(read)));
        }
        scan.apply_coverage(coverage);
    }
    provider.pool.ensure_available()?;
    scan.base.identity = Some(workloads.database_identity(
        &scan.base.server.database,
        &provider.endpoint_host,
        provider.endpoint_port,
    )?);
    scan.base.duration_ms = started.elapsed().as_secs_f64() * 1_000.0;
    Ok((scan, workloads))
}

async fn collect_posture(
    client: &mut ReadSession,
    probe: &Probe,
    properties: Option<&DatabasePropertiesRead>,
) -> Option<culprit_core::PostureSnapshot> {
    let last_integrity_check_days = properties
        .filter(|read| read.read_complete)
        .and_then(|read| read.observation.as_deref())
        .and_then(|props| culprit_core::engines::mssql_integrity_check_age_days(props, probe.is_azure_sql_database()));

    let unencrypted_sessions = if probe.can_read_dmvs() {
        client
            .query(
                "SELECT /* culprit */ COUNT_BIG(*) AS unencrypted_sessions \
                   FROM sys.dm_exec_connections AS c \
                   JOIN sys.dm_exec_sessions AS s ON s.session_id = c.session_id \
                  WHERE s.is_user_process = 1 \
                    AND s.database_id = DB_ID() \
                    AND c.session_id <> @@SPID \
                    AND c.encrypt_option = N'FALSE' \
                 OPTION (MAXDOP 1)",
                vec![],
                2,
            )
            .await
            .ok()
            .and_then(|rows| rows.first().and_then(|row| crate::read::integer(row, "unencrypted_sessions").ok()))
            .and_then(|count| u64::try_from(count).ok())
    } else {
        None
    };

    (last_integrity_check_days.is_some() || unencrypted_sessions.is_some()).then_some(culprit_core::PostureSnapshot {
        unencrypted_sessions,
        last_integrity_check_days,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::created_since_server_start;

    #[tokio::test]
    async fn readable_probe_collects_settings_and_reads_query_store_workload_to_completion() {
        use crate::query_store::window_sql::tests::{layout_row, row as window_row};
        use crate::resources::test_support::{FakeRead, replace};
        use crate::settings::tests::{
            options,
            probe_coverage::{assert_outcome, probe_coverage},
        };
        use crate::{query_store::Reader, sources, value::Val};
        use culprit_core::{SnapshotOptions, SourceState};

        let options_row = replace(
            &options(),
            &[("actual_state", Val::Int(2)), ("actual_state_desc", Val::Text("READ_WRITE".into()))],
        );
        let (probe, mut coverage) = probe_coverage(Some("13"), "13.0", 3, Some(Ok(vec![options_row]))).await;
        assert_outcome(&coverage, &sources::QUERY_STORE_SETTINGS, SourceState::Collected, None);
        assert!(coverage.outcomes().iter().all(|row| row.source != sources::QUERY_STORE.name));

        let layout = replace(&layout_row(), &[("waits", Val::Int(0))]);
        let window = replace(
            &window_row(),
            &[("database_name", Val::Text(probe.database.clone())), ("wait_stats_capture_mode_desc", Val::Null)],
        );
        let mut native = FakeRead::new(vec![
            Ok(vec![layout]),
            Ok(vec![window.clone()]),
            Ok(vec![]),       // Runtime statistics.
            Ok(vec![]),       // Missing-index askers.
            Ok(vec![]),       // Timeline interval layout.
            Ok(vec![]),       // Timeline points.
            Ok(vec![window]), // Final window verification.
        ]);
        let provider = crate::MssqlProvider {
            endpoint_host: "fixture.invalid".into(),
            endpoint_port: 1,
            environment: culprit_core::Environment::Development,
            pool: std::sync::Arc::new(crate::conn::Pool::new(
                crate::test_support::config(1, &probe.database, "unused", "culprit"),
                None,
            )),
        };
        let options = SnapshotOptions { window_minutes: 60, ..Default::default() };
        let (part, _) =
            super::collect_workload(&provider, &probe, &options, || Reader::new(&mut native)).await.unwrap();
        assert_eq!(native.closed, 1);
        coverage.merge(part.outcome);
        assert_outcome(&coverage, &sources::QUERY_STORE, SourceState::Empty, None);
        assert_outcome(&coverage, &sources::QUERY_STORE_SETTINGS, SourceState::Collected, None);
    }

    fn cache_result(coverage: culprit_core::Coverage, plan_errors: usize) -> crate::workload::WorkloadResult {
        let mut snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        let mut workload = snapshot.workload.take().unwrap();
        workload.kind = Some(culprit_core::WorkloadKind::PlanCache);
        assert!(!workload.queries.is_empty(), "the regression must preserve a real populated workload");
        crate::workload::WorkloadResult {
            database: None,
            workload,
            query_identities: Default::default(),
            compilation_statements: Default::default(),
            waits: vec![],
            plans_parsed: 1,
            plan_errors,
            coverage,
        }
    }

    #[test]
    fn partial_cache_binding_or_statistics_coverage_survives_normal_scan_admission_with_valid_runtime() {
        // A missing/changed binding and the bounded proof ceiling use the same native payload-coverage outcome.
        // Admission must preserve that state regardless of how many valid runtime rows were decoded.
        for reason in [
            culprit_core::message!("provider.mssql.plan_cache.partial_payloads"),
            culprit_core::message!("provider.mssql.plan_cache.partial_statistics"),
        ] {
            let mut source = culprit_core::Coverage::default();
            source.partial(&crate::sources::PLAN_CACHE, reason.clone());
            let result = cache_result(source, 2);
            let expected_time = result.workload.total_time_ms;
            let expected_executions = result.workload.total_executions;
            let expected_queries = result.workload.queries.len();
            let mut part = super::WorkloadPart::default();
            let result = part.outcome.read(&crate::sources::PLAN_CACHE, Ok(result)).unwrap();
            part.accept(&crate::sources::PLAN_CACHE, culprit_core::Capability::PlanCache, result);
            let workload = part.workload.as_ref().unwrap();
            assert_eq!(workload.total_time_ms, expected_time);
            assert_eq!(workload.total_executions, expected_executions);
            assert_eq!(workload.queries.len(), expected_queries);
            let outcomes = part.outcome.outcomes();
            let source = outcomes.iter().find(|source| source.source == crate::sources::PLAN_CACHE.name).unwrap();
            assert_eq!(source.state, culprit_core::SourceState::Partial);
            assert_eq!(source.reason.as_ref().and_then(culprit_core::LocalizedText::source), Some(&reason));
            assert!(part.outcome.has(culprit_core::Capability::PlanCache));
            assert!(
                part.outcome.has(culprit_core::Capability::QueryPlans),
                "available plans remain useful without claiming complete coverage"
            );
            let (_, _, notes) = part.outcome.finish();
            assert!(notes.iter().any(
                |note| note.collector == crate::sources::PLAN_CACHE.name && note.message.source() == Some(&reason)
            ));
            assert!(
                notes
                    .iter()
                    .any(|note| note.collector == "plans" && note.message.source() == Some(&super::unparsed_plans(2)))
            );
        }
    }

    #[test]
    fn fully_collected_workload_results_keep_success_and_do_not_invent_missing_plan_notes() {
        for (source, capability) in [
            (&crate::sources::PLAN_CACHE, culprit_core::Capability::PlanCache),
            (&crate::sources::QUERY_STORE, culprit_core::Capability::QueryStore),
        ] {
            let mut part = super::WorkloadPart::default();
            let result = part.outcome.read(source, Ok(cache_result(Default::default(), 0))).unwrap();
            part.accept(source, capability, result);
            assert_eq!(part.outcome.outcomes()[0].state, culprit_core::SourceState::Collected);
            assert!(part.outcome.has(capability));
            assert!(part.outcome.finish().2.is_empty());
        }
    }

    #[test]
    fn limited_catalog_visibility_cannot_turn_empty_sources_into_proven_absence_or_hide_a_failure() {
        let mut coverage = culprit_core::Coverage::default();
        for source in crate::sources::SCHEMA {
            coverage.read(source, Ok(()));
            coverage.completed(source, 0);
        }
        coverage.source_failed(&crate::sources::INDEXES, &culprit_mssql_knowledge::catalog::visibility::unavailable());
        let failed_reason = coverage
            .outcomes()
            .into_iter()
            .find(|outcome| outcome.source == crate::sources::INDEXES.name)
            .unwrap()
            .reason;
        super::restrict_catalog_scope(&mut coverage, super::probe::permission_unknown("VIEW DEFINITION"));
        for outcome in coverage.outcomes() {
            assert_eq!(outcome.state, culprit_core::SourceState::Partial, "{}", outcome.source);
            if outcome.source == crate::sources::INDEXES.name {
                assert_eq!(outcome.reason, failed_reason, "limited visibility cannot replace a recorded failure");
            } else {
                assert_eq!(
                    outcome.reason.as_ref().and_then(culprit_core::LocalizedText::source),
                    Some(&super::probe::permission_unknown("VIEW DEFINITION"))
                );
            }
        }
    }

    #[tokio::test]
    async fn scan_counter_lifetime_selects_the_original_catalog_name_without_an_extra_read_or_denial_fallback() {
        use crate::{
            resources::test_support::FakeRead,
            value::{Rec, Val},
        };
        let mut probe = crate::probe::tests::probe(crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE, false);
        probe.started_at = Some("2020-01-01T04:00:00Z".into());
        let original = Rec::of(&[("auto_close", Val::Int(0)), ("created", Val::Text("2020-01-01T06:00:00Z".into()))]);
        let mut native = FakeRead::new(vec![Ok(vec![original.clone()])]);
        assert_eq!(
            super::usage_counted_since(&mut native, &probe).await.unwrap().as_deref(),
            Some("2020-01-01T06:00:00Z")
        );
        assert_eq!(native.calls.len(), 1);
        assert!(native.calls[0].sql.starts_with(crate::database_identity::catalog::BINDING));
        assert!(native.calls[0].sql.contains("FROM sys.databases WHERE name=@culprit_catalog_current_name"));
        assert!(!native.calls[0].sql.contains("database_id = DB_ID()"));
        use crate::resources::test_support::replace;
        let server_start = Some("2021-01-01T00:00:00Z");
        let denied = culprit_core::Error::new(culprit_core::ErrorCode::PermissionDenied, "fixture denied");
        for (started_at, reply, unknown) in [
            (server_start, Ok(vec![original.clone()]), false),
            (None, Ok(vec![original.clone()]), true),
            (Some("invalid"), Ok(vec![original.clone()]), true),
            (server_start, Ok(vec![replace(&original, &[("auto_close", Val::Null)])]), true),
            (server_start, Ok(vec![replace(&original, &[("auto_close", Val::Int(2))])]), true),
            (server_start, Err(denied.into()), true),
        ] {
            probe.started_at = started_at.map(str::to_owned);
            let mut native = FakeRead::new(vec![reply]);
            let mut coverage = culprit_core::Coverage::default();
            coverage.completed(&crate::sources::INDEXES, 1);
            let mut snapshot: culprit_core::SnapshotDraft =
                serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
            let index = &mut snapshot.indexes[0];
            index.counters_since = None;
            let reads = index.reads;
            let writes = index.writes;
            super::collect_index_usage_lifetime(&mut native, &probe, std::slice::from_mut(index), &mut coverage).await;
            assert_eq!((index.reads, index.writes, index.counters_since.as_ref()), (reads, writes, None));
            assert_eq!(coverage.outcomes()[0].state, culprit_core::SourceState::Collected);
            let notes = coverage.finish().2;
            assert_eq!(notes.len(), usize::from(unknown));
            if unknown {
                assert_eq!(
                    notes[0].message.source(),
                    Some(&culprit_core::message!("provider.mssql.index_usage.lifetime_unknown"))
                );
            }
            assert_eq!(native.calls.len(), 1);
        }
    }

    #[test]
    fn created_since_server_start_only_reports_databases_created_after_server_boot() {
        let server_boot = Some("2026-03-10T12:00:00Z");
        // Created before server boot -> counters reset at server boot, so None.
        assert_eq!(created_since_server_start(server_boot, "2026-01-01T00:00:00Z".into()).unwrap(), None);
        // Created at the exact server boot second -> None.
        assert_eq!(created_since_server_start(server_boot, "2026-03-10T12:00:00Z".into()).unwrap(), None);
        // Restored/created after server boot -> returns database creation timestamp.
        assert_eq!(
            created_since_server_start(server_boot, "2026-03-12T08:30:00Z".into()).unwrap(),
            Some("2026-03-12T08:30:00Z".into()),
        );
        assert!(created_since_server_start(None, "2026-01-01T00:00:00Z".into()).is_err());
    }
    #[tokio::test]
    async fn a_shared_resource_read_populates_both_snapshot_consumers_and_coverage() {
        use crate::resources::{
            self,
            test_support::{FakeRead, row},
        };
        let mut io = FakeRead::new(vec![Ok(vec![row("2020-01-01T06:00:15Z")])]);
        let samples = resources::retained(&mut io).await.map_err(crate::read::ReadError::into_error).unwrap();
        let part = super::resource_part(Ok(samples), true, "GRANT VIEW DATABASE STATE TO [monitor];");
        assert_eq!(part.samples.len(), 1);
        assert_eq!(part.samples[0].memory_pct, None);
        assert_eq!(part.signals.len(), 1);
        assert_eq!(part.signals[0].key, culprit_core::signal_id::DATA_IO);
        assert!(part.outcome.has(culprit_core::Capability::ResourceUsage));
        let outcomes = part.outcome.outcomes();
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes.iter().all(|outcome| outcome.state == culprit_core::SourceState::Collected));
        assert_eq!(io.calls.len(), 1);
    }
    #[test]
    fn failed_resource_reads_lock_only_resource_capabilities_and_retain_the_exact_grant() {
        let grant = "GRANT VIEW DATABASE STATE TO [monitor];";
        let part = super::resource_part(
            Err(culprit_core::Error::new(culprit_core::ErrorCode::PermissionDenied, "fixture denied")),
            true,
            grant,
        );
        assert!(part.samples.is_empty());
        assert!(part.signals.is_empty());
        assert!(part.outcome.outcomes().iter().all(|outcome| outcome.state == culprit_core::SourceState::Unavailable));
        let (have, missing, notes) = part.outcome.finish();
        assert!(have.is_empty());
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].capability, culprit_core::Capability::ResourceUsage);
        assert_eq!(missing[0].fix.as_ref().map(culprit_core::LocalizedText::text), Some(grant));
        assert_eq!(notes.len(), 2);
    }
}

#[cfg(test)]
mod native_tests;
