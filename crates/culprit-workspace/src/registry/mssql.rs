//! Bind the SQL Server driver's settled results at native provider registration.
use culprit_core::telemetry::NativeDataset;
#[cfg(all(test, debug_assertions))]
mod activity_live_routes;
#[cfg(all(test, debug_assertions))]
mod activity_routes;
pub(crate) mod builtin_safety;
mod cache;
mod catalog;
mod logical;
#[cfg(all(test, debug_assertions))]
mod performance_routes;
#[cfg(test)]
mod profile_tests;
#[cfg(test)]
mod recipe_contract_tests;
pub(crate) mod recipes;
#[cfg(all(test, debug_assertions))]
mod scan;
#[cfg(all(test, debug_assertions))]
mod scripted;
#[cfg(all(test, debug_assertions))]
mod telemetry_routes;
use culprit_core::ProviderReadContext;
use culprit_core::facts::mssql::bind_reader_work as bind_source_metrics;
use culprit_core::{
    ChangeEvent, LiveState, LockWait, PopulationAcquisition, Provider, ProviderReads, QueryProgress, ServerStatement,
    SnapshotAcquisition, TelemetryProvider, WaitSample,
    facts::mssql::bind_plan,
    telemetry::{
        CollectionRequest, FocusedRecipeKind, RecipeSelector, RetainedActualPlan, SourceProfileAdmission,
        TelemetryCollection, TelemetrySource,
    },
};
use culprit_model::{ComponentVersion, DatabaseIdentity, NativeIdentity};
use culprit_model::{
    ResolvedEngine, ServerInfo, SessionAction,
    changes::{Period, PeriodData},
    deadlock::DeadlockReport,
    engine_access::EngineAccess,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_mssql_provider::ReaderWork;
use culprit_mssql_provider::{MssqlProvider, component_version};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::SourceShutdown;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::provider_observation::ProviderReadGap;
use culprit_protocol::{RetainedActualPlanRequest, SessionActionOutcome, SessionActionTarget};
use culprit_read::{ReaderObservation, ReaderObserver};
use std::sync::Arc;

fn builtin_guard(
    request: &CollectionRequest,
    admission: Option<&SourceProfileAdmission>,
) -> Result<Option<culprit_core::read_adapter::SourceProfileGuard>> {
    use culprit_core::read_adapter::SourceProfileGuard;
    admission
        .map(|admission| {
            let policy =
                admission.builtin_policy().ok_or_else(|| culprit_protocol::CollectionStop::SourceChanged.error())?;
            if !builtin_safety::verify(policy)? {
                return Err(culprit_protocol::CollectionStop::SourceChanged.error());
            }
            SourceProfileGuard::new(request, admission)
        })
        .transpose()
}

pub(super) struct MssqlBinding(pub(super) MssqlProvider);

impl MssqlBinding {
    pub(super) fn new(spec: &ConnectionSpec, context: ProviderReadContext) -> Result<Self> {
        let owner = super::driver_owner(spec, &context, culprit_portable_roster::engine_ids::MSSQL)?;
        let observer = context
            .is_observed()
            .then(|| -> Arc<dyn ReaderObserver<ReaderWork>> { Arc::new(ReadObservation(context.clone())) });
        let driver = MssqlProvider::new_in(spec, owner, observer)?;
        context.complete_reader_coverage();
        Ok(Self(driver))
    }

    fn census_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        culprit_core::facts::mssql::require_census_selection(request)?;
        let profile = activity_approval(request, admission)?;
        let reader = self.0.open_activity_census(&request.subject, &request.budget, profile)?;
        Ok(Box::new(culprit_core::facts::mssql::bind_census_capture(reader, request, bind_source_metrics)?))
    }

    fn operational_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        let approval = activity_approval(request, admission)?;
        let native = self.0.open_operational(&request.subject, &request.budget, approval)?;
        Ok(Box::new(culprit_core::facts::mssql::bind_operational_capture(native, request, bind_source_metrics)?))
    }
    fn counter_source(
        &self,
        point: culprit_mssql_provider::CounterRead,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        let approval = activity_approval(request, admission)?;
        let native = self.0.open_counter_capture(point, &request.subject, &request.budget, approval)?;
        Ok(Box::new(culprit_core::facts::mssql::bind_counter_capture(native, point, request, bind_source_metrics)?))
    }
    fn settings_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        let reader = self.0.open_settings(&request.budget, activity_approval(request, admission)?)?;
        Ok(Box::new(culprit_core::facts::mssql::bind_settings_capture(reader, request, bind_source_metrics)?))
    }

    fn deadlock_source(
        &self,
        request: &CollectionRequest,
        selection: culprit_mssql_provider::DeadlockSelection,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        let native = self.0.open_deadlocks(
            selection,
            activity_approval(request, admission)?,
            culprit_core::facts::mssql::deadlock_record_size,
        )?;
        Ok(Box::new(culprit_core::facts::mssql::RetainedHistorySource::deadlocks(native, request, bind_source_metrics)))
    }

    fn cleanup_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        culprit_core::facts::mssql::require_cleanup_selection(request)?;
        let reader = self.0.open_cleanup(&request.budget, activity_approval(request, admission)?)?;
        Ok(Box::new(culprit_core::facts::mssql::bind_cleanup_capture(reader, request, bind_source_metrics)?))
    }
    fn cache_entry_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        use culprit_core::read_adapter::{GuardedTelemetrySource, SourceProfileGuard};
        let guard = builtin_guard(request, admission)?;
        let focus = culprit_core::facts::mssql::cache_entry_focus(request)?.clone();
        let reader =
            self.0.open_cache_entry(focus, &request.budget, guard.as_ref().map(SourceProfileGuard::native_guard))?;
        let source = culprit_core::facts::mssql::bind_cache_entry_capture(reader, request, bind_source_metrics)?;
        match guard {
            Some(guard) => Ok(Box::new(GuardedTelemetrySource::new(source, guard))),
            None => Ok(Box::new(source)),
        }
    }

    fn page_writers_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        use culprit_core::{
            facts::mssql::{bind_writer_capture, writer_request, writer_wire_size},
            read_adapter::{GuardedTelemetrySource, SourceProfileGuard},
        };
        let guard = builtin_guard(request, admission)?;
        let lookup = writer_request(request)?;
        let reader = self.0.open_page_writers(
            lookup,
            &request.budget,
            writer_wire_size,
            guard.as_ref().map(SourceProfileGuard::native_guard),
        )?;
        let source = bind_writer_capture(reader, request, bind_source_metrics)?;
        match guard {
            Some(guard) => Ok(Box::new(GuardedTelemetrySource::new(source, guard))),
            None => Ok(Box::new(source)),
        }
    }

    fn page_holders_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        use culprit_core::{
            facts::mssql::{bind_holder_capture, holder_request, holder_wire_size},
            read_adapter::{GuardedTelemetrySource, SourceProfileGuard},
        };
        let guard = builtin_guard(request, admission)?;
        let lookup = holder_request(request)?;
        let reader = self.0.open_page_holders(
            lookup,
            &request.budget,
            holder_wire_size,
            guard.as_ref().map(SourceProfileGuard::native_guard),
        )?;
        let source = bind_holder_capture(reader, request, bind_source_metrics)?;
        match guard {
            Some(guard) => Ok(Box::new(GuardedTelemetrySource::new(source, guard))),
            None => Ok(Box::new(source)),
        }
    }

    fn page_population_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        use culprit_core::read_adapter::{GuardedTelemetrySource, SourceProfileGuard};
        let population = culprit_core::facts::mssql::page_population_request(request)?;
        let guard = builtin_guard(request, admission)?;
        let reader = self.0.open_page_population(
            population,
            &request.budget,
            guard.as_ref().map(SourceProfileGuard::native_guard),
        )?;
        let source = culprit_core::facts::mssql::bind_page_population_capture(reader, request, bind_source_metrics)?;
        match guard {
            Some(guard) => Ok(Box::new(GuardedTelemetrySource::new(source, guard))),
            None => Ok(Box::new(source)),
        }
    }

    fn task_space_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        use culprit_core::read_adapter::{GuardedTelemetrySource, SourceProfileGuard};
        let guard = builtin_guard(request, admission)?;
        let scope = culprit_core::facts::mssql::task_space_request(request)?;
        let reader =
            self.0.open_task_space(scope, &request.budget, guard.as_ref().map(SourceProfileGuard::native_guard))?;
        let source = culprit_core::facts::mssql::bind_task_space_capture(reader, request, bind_source_metrics)?;
        match guard {
            Some(guard) => Ok(Box::new(GuardedTelemetrySource::new(source, guard))),
            None => Ok(Box::new(source)),
        }
    }

    fn worker_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        use culprit_core::read_adapter::{GuardedTelemetrySource, SourceProfileGuard};
        let guard = builtin_guard(request, admission)?;
        let expected = culprit_core::facts::mssql::worker_request(request)?;
        let reader =
            self.0.open_worker(expected, &request.budget, guard.as_ref().map(SourceProfileGuard::native_guard))?;
        let source = culprit_core::facts::mssql::bind_worker_capture(reader, request, bind_source_metrics)?;
        match guard {
            Some(guard) => Ok(Box::new(GuardedTelemetrySource::new(source, guard))),
            None => Ok(Box::new(source)),
        }
    }

    fn readable_secondary_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        use culprit_core::{
            facts::mssql::{bind_recovery_capture, recovery_request},
            read_adapter::{GuardedTelemetrySource, SourceProfileGuard},
        };
        let (origin, scope) = recovery_request(request)?;
        let guard = builtin_guard(request, admission)?;
        let reader = self.0.open_recovery(
            origin,
            scope,
            &request.budget,
            guard.as_ref().map(SourceProfileGuard::native_guard),
        )?;
        let source = bind_recovery_capture(reader, request, bind_source_metrics)?;
        match guard {
            Some(guard) => Ok(Box::new(GuardedTelemetrySource::new(source, guard))),
            None => Ok(Box::new(source)),
        }
    }

    fn execution_profile_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        use culprit_core::{
            facts::mssql::{bind_execution_capture, execution_profile_request},
            read_adapter::{GuardedTelemetrySource, SourceProfileGuard},
        };
        let guard = builtin_guard(request, admission)?;
        let focus = execution_profile_request(request)?;
        let reader = self.0.open_execution_profile(
            focus,
            &request.budget,
            guard.as_ref().map(SourceProfileGuard::native_guard),
        )?;
        let source = bind_execution_capture(reader, request, bind_source_metrics)?;
        match guard {
            Some(guard) => Ok(Box::new(GuardedTelemetrySource::new(source, guard))),
            None => Ok(Box::new(source)),
        }
    }

    fn current_work_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        use culprit_core::{
            facts::mssql::{bind_current_work_capture, current_work_request},
            read_adapter::{GuardedTelemetrySource, SourceProfileGuard},
        };
        let guard = builtin_guard(request, admission)?;
        let origin = current_work_request(request)?;
        let reader =
            self.0.open_current_work(origin, &request.budget, guard.as_ref().map(SourceProfileGuard::native_guard))?;
        let source = bind_current_work_capture(reader, request, bind_source_metrics)?;
        match guard {
            Some(guard) => Ok(Box::new(GuardedTelemetrySource::new(source, guard))),
            None => Ok(Box::new(source)),
        }
    }

    fn compiler_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        use culprit_core::read_adapter::{GuardedTelemetrySource, SourceProfileGuard};
        let guard = builtin_guard(request, admission)?;
        let lookup = culprit_core::facts::mssql::compiler_request(request)?;
        let reader =
            self.0.open_compiler(lookup, &request.budget, guard.as_ref().map(SourceProfileGuard::native_guard))?;
        let source = culprit_core::facts::mssql::bind_compiler_capture(reader, request, bind_source_metrics)?;
        match guard {
            Some(guard) => Ok(Box::new(GuardedTelemetrySource::new(source, guard))),
            None => Ok(Box::new(source)),
        }
    }

    fn request_memory_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        use culprit_core::read_adapter::{GuardedTelemetrySource, SourceProfileGuard};
        let guard = builtin_guard(request, admission)?;
        let lookup = culprit_core::facts::mssql::grant_request(request)?;
        let reader = self.0.open_request_memory(
            lookup,
            &request.budget,
            guard.as_ref().map(SourceProfileGuard::native_guard),
        )?;
        let source = culprit_core::facts::mssql::bind_grant_capture(reader, request, bind_source_metrics)?;
        match guard {
            Some(guard) => Ok(Box::new(GuardedTelemetrySource::new(source, guard))),
            None => Ok(Box::new(source)),
        }
    }

    fn blocking_source(
        &self,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        let lookup = culprit_core::facts::mssql::blocking_request(request)?;
        let profile = activity_approval(request, admission)?;
        let reader = self.0.open_blocking(lookup, &request.budget, profile)?;
        Ok(Box::new(culprit_core::facts::mssql::bind_blocking_capture(reader, request, bind_source_metrics)?))
    }
}

fn activity_approval(
    request: &CollectionRequest,
    admission: Option<&SourceProfileAdmission>,
) -> Result<Option<culprit_mssql_provider::ActivityApproval>> {
    admission
        .map(|admission| culprit_core::facts::mssql::activity_read_approval(request, admission, builtin_safety::verify))
        .transpose()
}

struct ReadObservation(ProviderReadContext);

impl ReaderObserver<ReaderWork> for ReadObservation {
    fn reader_started(&self, owner: ResolvedEngine) -> ReaderObservation<ReaderWork> {
        let reader = self.0.reader(owner.id());
        let observer = reader.observer();
        ReaderObservation {
            checkpoint: Arc::new(move |queries, work| {
                let (source, setup) = work.map(|work: ReaderWork| (work.source, work.setup)).unwrap_or_default();
                observer.checkpoint(queries, source.map(bind_source_metrics));
                if let Some((queries, metrics)) = setup {
                    observer.setup_checkpoint(queries, metrics.map(Into::into));
                }
            }),
            settle: Box::new(move |shutdown| reader.finish(shutdown)),
        }
    }

    fn untracked_enrichment(&self) {
        self.0.partial_reader_coverage(ProviderReadGap::UnhookedEnrichment);
    }
}

#[async_trait::async_trait]
impl ProviderReads for MssqlBinding {
    fn collector_version(&self) -> ComponentVersion {
        component_version()
    }
    fn engine(&self) -> ResolvedEngine {
        self.0.engine()
    }
    fn source_shutdown(&self) -> SourceShutdown {
        self.0.source_shutdown()
    }
    async fn probe(&self) -> Result<ServerInfo> {
        self.0.probe().await
    }
    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        let input = self.0.read_snapshot(connection, options).await?;
        SnapshotAcquisition::from_mssql_readings(input, options)
    }
    async fn acquire_populations(&self, connection: &str, options: &SnapshotOptions) -> Result<PopulationAcquisition> {
        let input = self.0.read_populations(connection, options).await?;
        PopulationAcquisition::from_mssql_readings(input, options)
    }
    async fn lock_waits(&self) -> Result<Vec<LockWait>> {
        self.0
            .lock_waits()
            .await
            .map(|waits| waits.into_iter().map(|wait| wait.map_native(|never| match never {})).collect())
    }
    async fn deadlocks_in(&self, since_hours: f64, _engine: EngineAccess) -> Result<DeadlockReport> {
        self.0.deadlocks(since_hours).await
    }
    async fn recorded_changes_in(&self, since: &str, _engine: EngineAccess) -> Result<Vec<ChangeEvent>> {
        self.0
            .recorded_changes(since)
            .await
            .map(|changes| changes.into_iter().map(culprit_core::facts::mssql::bind_catalog_change).collect())
    }
    async fn wait_sample(&self, seconds: u32) -> Result<WaitSample> {
        self.0.wait_sample(seconds).await.map(|sample| sample.map_categories(Into::into))
    }
    async fn period_stats(
        &self,
        baseline: &Period,
        recent: &Period,
        population: Option<&NativeIdentity>,
    ) -> Result<Option<PeriodData>> {
        self.0.period_stats(baseline, recent, population).await
    }
    async fn query_progress(&self, session: &str, with_plan: bool) -> Result<QueryProgress> {
        self.0.query_progress(session, with_plan).await.and_then(culprit_core::facts::mssql::bind_progress)
    }
    async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
        self.0.stored_plan(query_id, plan_id).await?.map(bind_plan).transpose()
    }
    async fn last_actual_plan(&self, request: &RetainedActualPlanRequest) -> Result<RetainedActualPlan> {
        let retained = self.0.last_actual_plan(request).await?;
        Ok(RetainedActualPlan { plan: bind_plan(retained.plan)?, provenance: retained.provenance })
    }
}

#[async_trait::async_trait]
impl Provider for MssqlBinding {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
    }
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        bind_plan(self.0.explain(sql, mode).await?)
    }
    async fn interrupt_session(
        &self,
        target: &SessionActionTarget,
        action: SessionAction,
    ) -> Result<SessionActionOutcome> {
        self.0.interrupt_session(target, action).await
    }
    async fn live(&self) -> Result<LiveState> {
        self.0.live().await.and_then(culprit_core::facts::mssql::bind_live)
    }
    async fn live_with_database(&self) -> Result<(LiveState, Option<DatabaseIdentity>)> {
        let (live, database) = self.0.live_with_database().await?;
        Ok((culprit_core::facts::mssql::bind_live(live)?, database))
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.run(sql, limit).await
    }
    async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.preview(sql, limit).await
    }
    async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.execute(sql, limit).await
    }
    async fn statement_types(&self, sql: &str) -> Result<Option<Vec<ServerStatement>>> {
        Ok(self
            .0
            .statement_types(sql)
            .await?
            .map(|labels| labels.into_iter().map(|label| ServerStatement::for_engine(self.engine(), label)).collect()))
    }
}

impl MssqlBinding {
    fn ordinary_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        use recipes::{MssqlCollectionPlan, MssqlFrozenKind};
        match recipes::plan_collection(request)? {
            MssqlCollectionPlan::Deadlocks(selection) => self.deadlock_source(request, selection, None),
            MssqlCollectionPlan::ManagedInstance(selection) => {
                let reader = self.0.open_managed_instance(selection)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_managed_instance_capture(
                    reader,
                    request,
                    bind_source_metrics,
                )?))
            }
            MssqlCollectionPlan::ResourceHistory(selection) => {
                let reader = self.0.open_resource_history(selection)?;
                Ok(Box::new(culprit_core::facts::mssql::RetainedHistorySource::resources(
                    reader,
                    request,
                    bind_source_metrics,
                )))
            }
            MssqlCollectionPlan::QueryHistory(selection) => {
                let reader = self.0.open_query_history(selection)?;
                Ok(Box::new(culprit_core::facts::mssql::QueryStoreSource::new(reader, bind_source_metrics)))
            }
            MssqlCollectionPlan::Logical(read, request) => self.logical_source(read, &request, None),
            MssqlCollectionPlan::Cache(read, request) => self.cache_source(read, &request, None),
            MssqlCollectionPlan::Catalog(read, request) => self.catalog_source(read, &request),
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::Counters(point), request) => {
                self.counter_source(point, &request, None)
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::Processor(point), request) => {
                let reader = self.0.open_processor_capture(point, &request.subject, &request.budget)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_processor_capture(
                    reader,
                    point,
                    &request,
                    bind_source_metrics,
                )?))
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::LocalPoint(point), request) => {
                let reader = self.0.open_local_point(point, &request.budget)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_local_point(
                    reader,
                    point,
                    &request,
                    bind_source_metrics,
                )?))
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::Settings, request) => self.settings_source(&request, None),
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::PoolSettings, request) => {
                let reader = self.0.open_pool_settings(&request.subject, &request.budget)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_pool_settings_capture(
                    reader,
                    &request,
                    bind_source_metrics,
                )?))
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::MissingIndexes, request) => {
                let reader = self.0.open_missing_indexes(&request.budget)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_missing_index_capture(
                    reader,
                    &request,
                    bind_source_metrics,
                )?))
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::ColumnstoreRowgroups, request) => {
                let target = culprit_core::facts::mssql::columnstore_target(&request)?.clone();
                let native = self.0.open_columnstore(target, &request.budget)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_columnstore_capture(
                    native,
                    &request,
                    bind_source_metrics,
                )?))
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::FullTextPopulations, request) => {
                let target = culprit_core::facts::mssql::full_text_target(&request)?.clone();
                let native = self.0.open_full_text(target, &request.budget)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_full_text_capture(native, &request, bind_source_metrics)?))
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::TableMemory, request) => {
                let target = culprit_core::facts::mssql::table_memory_target(&request)?.clone();
                let native = self.0.open_table_memory(target, &request.budget)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_table_memory_capture(
                    native,
                    &request,
                    bind_source_metrics,
                )?))
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::CacheEntryMemory, request) => {
                self.cache_entry_source(&request, None)
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::QueryPlan(point), request) => {
                let reader = self.0.open_query_plan(point, &request.budget)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_query_plan_capture(
                    reader,
                    point,
                    &request,
                    bind_source_metrics,
                )?))
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::ChangeCapture(family), request) => {
                let reader = self.0.open_change_capture(family, &request.budget)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_change_capture(
                    reader,
                    &request,
                    family,
                    bind_source_metrics,
                )?))
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::Replication, request) => {
                let reader = self.0.open_replication(&request.budget)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_replication_capture(
                    reader,
                    &request,
                    bind_source_metrics,
                )?))
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::ExtendedEvents, request) => {
                let reader = self.0.open_extended_events(&request.subject, &request.budget)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_extended_events_capture(
                    reader,
                    &request,
                    bind_source_metrics,
                )?))
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::BackupHistory, request) => {
                let reader = self.0.open_backup_history(&request.budget)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_backup_history_capture(
                    reader,
                    &request,
                    bind_source_metrics,
                )?))
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::Census, request) => self.census_source(&request, None),
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::Blocking, request) => self.blocking_source(&request, None),
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::AgentJobs, request) => {
                culprit_core::facts::mssql::require_agent_selection(&request)?;
                let reader = self.0.open_agent_jobs(&request.subject, &request.budget)?;
                Ok(Box::new(culprit_core::facts::mssql::bind_agent_capture(reader, &request, bind_source_metrics)?))
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::Cleanup, request) => self.cleanup_source(&request, None),
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::PageWriters, request) => {
                self.page_writers_source(&request, None)
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::PageHolders, request) => {
                self.page_holders_source(&request, None)
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::PagePopulation, request) => {
                self.page_population_source(&request, None)
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::TaskSpace, request) => self.task_space_source(&request, None),
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::WorkerStarvation, request) => {
                self.worker_source(&request, None)
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::ReadableSecondaryRecovery, request) => {
                self.readable_secondary_source(&request, None)
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::CurrentExecutionProfile, request) => {
                self.execution_profile_source(&request, None)
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::CurrentRequestWork, request) => {
                self.current_work_source(&request, None)
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::CompilerAdmission, request) => {
                self.compiler_source(&request, None)
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::RequestMemory, request) => {
                self.request_memory_source(&request, None)
            }
            MssqlCollectionPlan::Frozen(MssqlFrozenKind::Operational, request) => {
                self.operational_source(&request, None)
            }
        }
    }
    fn builtin_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
        profile: &culprit_core::telemetry::SourceProfileAdmission,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        profile.builtin_policy().ok_or_else(|| culprit_protocol::CollectionStop::SourceChanged.error())?;
        match profile.selector() {
            RecipeSelector::Collection(TelemetryCollection::Snapshot(
                culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
                    culprit_mssql_portable::capture::MssqlDataset::QueryCompilation,
                )),
            )) => self.logical_source(culprit_mssql_provider::LogicalRead::QueryCompilation, request, Some(profile)),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(
                culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
                    culprit_mssql_portable::capture::MssqlDataset::HyperscaleLogComponents,
                )),
            )) => self.logical_source(
                culprit_mssql_provider::LogicalRead::HyperscaleLogComponents,
                request,
                Some(profile),
            ),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(
                culprit_core::telemetry::SnapshotDataset::Settings,
            )) => self.settings_source(request, Some(profile)),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(
                culprit_core::telemetry::SnapshotDataset::Cleanup,
            )) => self.cleanup_source(request, Some(profile)),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(
                culprit_core::telemetry::SnapshotDataset::RetainedPlans,
            )) => self.cache_source(culprit_mssql_provider::CacheRead::RetainedPlans, request, Some(profile)),
            RecipeSelector::Collection(TelemetryCollection::Activity) => self.census_source(request, Some(profile)),
            RecipeSelector::Collection(TelemetryCollection::DeadlockHistory) => {
                self.deadlock_source(request, recipes::deadlock_selection(request, true)?, Some(profile))
            }
            RecipeSelector::Focused(FocusedRecipeKind::Blocking) => self.blocking_source(request, Some(profile)),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(
                culprit_core::telemetry::SnapshotDataset::ReadableSecondaryRecovery,
            )) => self.readable_secondary_source(request, Some(profile)),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(
                culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
                    culprit_mssql_portable::capture::MssqlDataset::CurrentExecutionProfile,
                )),
            )) => self.execution_profile_source(request, Some(profile)),
            RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork) => {
                self.current_work_source(request, Some(profile))
            }
            selector
                if selector
                    == culprit_core::telemetry::SourceReadQuestion::Mssql(
                        culprit_mssql_portable::capture::MssqlQuestion::WorkerStarvation,
                    )
                    .selector() =>
            {
                self.worker_source(request, Some(profile))
            }
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                culprit_mssql_portable::capture::MssqlFocusedRecipeKind::CompilationAdmission,
            )) => self.compiler_source(request, Some(profile)),
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                culprit_mssql_portable::capture::MssqlFocusedRecipeKind::RequestMemory,
            ))
            | RecipeSelector::Collection(TelemetryCollection::Snapshot(
                culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
                    culprit_mssql_portable::capture::MssqlDataset::CurrentRequestMemory,
                )),
            )) => self.request_memory_source(request, Some(profile)),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(
                culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
                    culprit_mssql_portable::capture::MssqlDataset::TaskSpace,
                )),
            )) => self.task_space_source(request, Some(profile)),
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWaitWriters,
            )) => self.page_writers_source(request, Some(profile)),
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageTaskHolders,
            )) => self.page_holders_source(request, Some(profile)),
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWaitTasks
                | culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWait,
            )) => self.page_population_source(request, Some(profile)),
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                culprit_mssql_portable::capture::MssqlFocusedRecipeKind::CacheEntryMemory,
            )) => self.cache_entry_source(request, Some(profile)),
            _ => {
                let policy =
                    profile.builtin_policy().ok_or_else(|| culprit_protocol::CollectionStop::SourceChanged.error())?;
                if !builtin_safety::verify(policy)? {
                    return Err(culprit_protocol::CollectionStop::SourceChanged.error());
                }
                match profile.selector() {
                    RecipeSelector::Collection(TelemetryCollection::Snapshot(
                        culprit_core::telemetry::SnapshotDataset::Operational
                        | culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
                            culprit_mssql_portable::capture::MssqlDataset::MemoryFailures
                            | culprit_mssql_portable::capture::MssqlDataset::WaitCounters,
                        )),
                    )) => recipes::profile_source(self, request, profile),
                    _ => Err(culprit_protocol::CollectionStop::InvalidPage.error()),
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl TelemetryProvider for MssqlBinding {
    async fn telemetry_resources(
        &self,
        request: &culprit_core::telemetry::ResourceDiscoveryRequest,
    ) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
        let resource = self.0.discover_resource(request.kind, &request.budget).await?;
        culprit_core::facts::mssql::bind_resource_discovery(request, resource, recipes::collections_for)
    }
    fn telemetry_source(
        &self,
        input: culprit_core::TelemetryRequest<'_>,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        use culprit_core::TelemetryRequest;
        match input {
            TelemetryRequest::Ordinary(request) => self.ordinary_source(request),
            TelemetryRequest::Profiled { request, profile } if profile.qualification().is_some() => {
                recipes::profile_source(self, request, profile)
            }
            TelemetryRequest::Profiled { request, profile } => self.builtin_source(request, profile),
        }
    }
    async fn telemetry_intervals(
        &self,
        request: &culprit_protocol::collector_fleet::IntervalDiscoveryRequest,
    ) -> Result<culprit_protocol::collector_fleet::IntervalDiscoveryPage> {
        self.0.telemetry_intervals(request).await
    }
}

#[cfg(test)]
mod tests {
    use culprit_protocol::SourceShutdown;

    use super::*;
    use culprit_core::ProviderReadObservation;
    use culprit_protocol::provider_observation::{
        ProviderReadCoverage, ProviderReadDisposition, ProviderSetupAccounting,
    };
    use culprit_protocol::provider_observation::{ProviderReadKind, ProviderReaderDisposition};

    #[test]
    fn catalog_change_binds_the_original_trigger_time_and_parent_table() {
        use culprit_mssql::catalog::{
            changes::{CatalogChange, CatalogChangeAction},
            objects::MssqlCatalogObject,
        };
        let change = CatalogChange {
            object: MssqlCatalogObject {
                identity: culprit_mssql_portable::plan::MssqlObjectIdentity {
                    database_id: 7,
                    object_id: 21,
                    created_without_offset: "2020-01-01T04:00:00.0000000".into(),
                },
                schema: "dbo".into(),
                name: "OrderAudit".into(),
                native_type: "TR".into(),
                modified_without_offset: "2020-02-02T18:00:00.0000000".into(),
                parent_object_id: Some(19),
                parent_schema: Some("sales".into()),
                parent_name: Some("Orders".into()),
            },
            action: CatalogChangeAction::Changed,
            at: "2020-02-02T15:00:00Z".into(),
        };
        let event = culprit_core::facts::mssql::bind_catalog_change(change);
        assert_eq!(event.id, "code:dbo.orderaudit:2020-02-02T15:00:00Z");
        assert_eq!(event.source, culprit_model::events::EventSource::Database);
        assert_eq!(event.action, Some(culprit_model::events::EventAction::Changed));
        assert_eq!(event.table.as_deref(), Some("sales.Orders"));
        assert_eq!(event.object.as_deref(), Some("dbo.OrderAudit"));
        assert_eq!(event.title.text(), "Trigger OrderAudit on sales.Orders was altered");
    }

    #[test]
    fn separate_setup_and_source_checkpoints_follow_the_original_reader_settlement() {
        let engine =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        for (measured, disposition) in [
            (true, ProviderReaderDisposition::Quiescent),
            (false, ProviderReaderDisposition::Quiescent),
            (true, ProviderReaderDisposition::Abandoned),
        ] {
            let read =
                ProviderReadObservation::begin("0123456789abcdef0123456789abcdef".into(), ProviderReadKind::Probe)
                    .unwrap();
            let operation = read.operation().unwrap();
            let context = operation.context();
            context.complete_reader_coverage();
            let observer = ReadObservation(context).reader_started(engine);
            let metrics =
                measured.then(|| culprit_read::ReadMetricsRecorder::with_grammar(engine.grammar()).snapshot().unwrap());
            let source = metrics.clone().map(|client| {
                culprit_mssql::resources::session_read::qualification::SourceReadMetrics { client, session: None }
            });
            (observer.checkpoint)(0, Some(ReaderWork { source, setup: Some((0, metrics)) }));
            if disposition == ProviderReaderDisposition::Quiescent {
                (observer.settle)(SourceShutdown::Quiescent);
            } else {
                drop(observer);
            }
            let _ = operation.source_finished(
                &Ok::<(), culprit_model::Error>(()),
                ProviderReadDisposition::NotStarted,
                Ok(()),
            );
            let attempt = read.finish(Ok(()));
            let summary = attempt.acquisition().unwrap();
            assert!(summary.is_valid());
            let reader = &summary.readers[0];
            assert_eq!(reader.queries, Some(0));
            assert_eq!(reader.setup_queries, Some(0));
            assert_eq!(reader.setup_accounting, ProviderSetupAccounting::Separate);
            assert_eq!(reader.disposition, disposition);
            let expected = match (measured, disposition) {
                (false, _) => ProviderReadCoverage::Partial {
                    gaps: vec![ProviderReadGap::MissingReaderSnapshot, ProviderReadGap::MissingSetupSnapshot],
                },
                (_, ProviderReaderDisposition::Abandoned) => {
                    ProviderReadCoverage::Partial { gaps: vec![ProviderReadGap::ReaderAbandoned] }
                }
                _ => ProviderReadCoverage::Complete,
            };
            assert_eq!(summary.coverage, expected);
        }
    }
}

#[cfg(all(test, feature = "mssql-native-tests"))]
mod native_captures;

#[cfg(all(test, feature = "mssql-native-tests"))]
pub(crate) mod fixture_source;
#[cfg(all(test, feature = "mssql-native-tests"))]
mod refused_connection;
#[cfg(test)]
mod relational_inputs;
