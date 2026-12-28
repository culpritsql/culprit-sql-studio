//! Bind the SQL Server driver's settled results at native provider registration.
#[cfg(all(test, debug_assertions))]
mod activity_live_routes;
#[cfg(all(test, debug_assertions))]
mod activity_routes;
#[cfg(all(test, debug_assertions))]
mod assertions;
#[cfg(test)]
#[path = "../../../../../tests/support/capture_fixtures/baseline_profile.rs"]
mod baseline_profile;
mod builtin_safety;
mod captures;
mod declared;
#[cfg(test)]
mod history_after_a_restart;
#[cfg(test)]
mod outbox_capture;
#[cfg(all(test, debug_assertions))]
mod performance_routes;
#[cfg(test)]
mod profile_tests;
#[cfg(all(test, debug_assertions))]
mod question_room;
#[cfg(test)]
mod recipe_contract_tests;
mod recipes;
#[cfg(test)]
mod saved;
#[cfg(all(test, debug_assertions))]
mod scan;
#[cfg(all(test, debug_assertions))]
mod scripted;
mod snapshot;
#[cfg(all(test, debug_assertions))]
mod telemetry_routes;
pub use culprit_core::facts::EngineFact;
use culprit_core::{
    ChangeEvent, ListedLocks, LiveState, PopulationAcquisition, QueryProgress, SnapshotAcquisition, WaitSample,
    telemetry::{CollectionRequest, RetainedActualPlan, TelemetrySource},
};
use culprit_model::{ComponentVersion, DatabaseIdentity, NativeIdentity};
use culprit_model::{
    Engine, ServerInfo, SessionAction,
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
use culprit_provider_contract::{
    BuiltinSafety, CostQualification, Provider, ProviderConstructionPolicy, ProviderDeclaration, ProviderReadContext,
    ProviderReads, ServerStatement, SourceProfileAdmission, TelemetryProvider, TelemetryRequest,
};
use culprit_read::{ReaderObservation, ReaderObserver};
use std::sync::Arc;

/// Host instantiation of the SQL Server fact catalogue.
pub type MssqlFact = culprit_mssql::facts::MssqlFact<
    culprit_core::telemetry::ActivityObservation,
    culprit_core::telemetry::CollectionDescription,
    culprit_core::Observation,
>;

/// Attach an owner-finished SQL Server plan to the native plan union.
pub fn bind_plan(plan: culprit_model::plan::PlanWire<culprit_mssql_portable::plan::MssqlPlanFacts>) -> Result<Plan> {
    if plan.engine_id() != &culprit_mssql_portable::ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    culprit_portable_roster::lift_plan(plan)
}

/// Bind a Query Store runtime or wait fragment to its host telemetry record variant.
pub fn bind_fragment(
    fragment: culprit_mssql::query_store::fragment::QueryStoreFragment,
) -> culprit_core::telemetry::TelemetryRecord {
    use culprit_mssql::query_store::fragment::QueryStoreFragment;
    match fragment {
        QueryStoreFragment::QueryRuntime(row) => culprit_core::telemetry::TelemetryRecord::QueryRuntime(row),
        QueryStoreFragment::QueryWaits(row) => culprit_core::telemetry::TelemetryRecord::QueryWaits(row),
    }
}

pub mod telemetry {
    pub use culprit_core::telemetry::*;

    pub type CleanupSnapshot = culprit_mssql::operations::transactions::CleanupSnapshot<culprit_core::Observation>;
    pub type CompilationSnapshot =
        culprit_mssql::query_store::compilation::capture::CompilationSnapshot<culprit_core::Observation>;
    pub type CompilerAdmissionSnapshot =
        culprit_mssql::request_work::compiler::snapshot::CompilerAdmissionSnapshot<culprit_core::Observation>;
    pub type CompilerWaiterObservation =
        culprit_mssql::request_work::compiler::CompilerWaiterObservation<ActivityObservation>;
    pub type MssqlCurrentExecutionProfilePoint =
        culprit_mssql::request_work::execution_profile::MssqlCurrentExecutionProfilePoint<ActivityRequestFocus>;
    pub type MssqlPageTaskHolder =
        culprit_mssql::request_work::page_waits::holders::MssqlPageTaskHolder<ActivityObservation>;
    pub type MssqlPageTaskHolderPoint =
        culprit_mssql::request_work::page_waits::holders::MssqlPageTaskHolderPoint<ActivityObservation>;
    pub type PageTaskHolderFocus =
        culprit_mssql::request_work::page_waits::focus::holders::PageTaskHolderFocus<ActivityObservation>;
    pub type PageTaskHolderObservation =
        culprit_mssql::request_work::page_waits::holders::PageTaskHolderObservation<ActivityObservation>;
    pub type PageWaitObservation = culprit_mssql::request_work::page_waits::PageWaitObservation<ActivityObservation>;
    pub type PageWaitSnapshot = culprit_mssql::request_work::page_waits::PageWaitSnapshot<ActivityObservation>;
    pub type PageWaitWriterCandidate =
        culprit_mssql::request_work::page_waits::writers::PageWaitWriterCandidate<ActivityObservation>;
    pub type PageWaitWriterFocus =
        culprit_mssql::request_work::page_waits::focus::writers::PageWaitWriterFocus<ActivityObservation>;
    pub type PageWaitWriterObservation =
        culprit_mssql::request_work::page_waits::writers::PageWaitWriterObservation<ActivityObservation>;
    pub type ExecutionGrantObservation =
        culprit_mssql::request_work::memory::ExecutionGrantObservation<ActivityObservation>;
    pub type RequestMemorySnapshot = culprit_mssql::request_work::memory::RequestMemorySnapshot<ActivityObservation>;
    pub type StatementGrantSnapshot = culprit_mssql::plan_cache::grants::StatementGrantSnapshot<CollectionDescription>;
    pub type CachedRuntimeRead =
        culprit_mssql::plan_cache::runtime::read::CachedRuntimeRead<CollectionDescription, culprit_core::Observation>;
    pub type RecordedChangeCaptureHistories =
        culprit_mssql::operations::change_capture::history::RecordedChangeCaptureHistories<CapturedOperationalRead>;
    pub type MssqlWorkerRequest = culprit_mssql::request_work::workers::MssqlWorkerRequest<ActivityObservation>;
    pub type MssqlWorkerStarvationPoint =
        culprit_mssql::request_work::workers::MssqlWorkerStarvationPoint<ActivityObservation>;
    pub use culprit_mssql::diagnostic_signal::MssqlDiagnosticSignal;
    pub use culprit_mssql::resources::space::read::StorageRead;
    pub type TaskSpaceObservation = culprit_mssql::request_work::task_space::TaskSpaceObservation<ActivityObservation>;
    pub type TaskSpaceSnapshot = culprit_mssql::request_work::task_space::TaskSpaceSnapshot<ActivityObservation>;
    pub type MssqlReadableSecondaryRecoveryPoint = culprit_protocol::secondary_recovery::SecondaryRecoveryPoint<
        ActivityRequestFocus,
        culprit_mssql::replication::recovery::MssqlRecoveryEndpoint,
    >;
    pub type MssqlAnswer = culprit_mssql::source_read::MssqlAnswer;
    pub type MssqlPrerequisite = culprit_mssql::source_read::MssqlPrerequisite<ActivityObservation>;
    pub type CurrentExecutionPrerequisite =
        culprit_mssql::source_read::CurrentExecutionPrerequisite<ActivityObservation>;
    pub type ActivityCompilationAdmissionFocusResult =
        culprit_mssql::request_work::compiler::focus::ActivityCompilationAdmissionFocusResult<ActivityObservation>;
    pub type ActivityRequestMemoryFocusResult =
        culprit_mssql::request_work::memory::focused::ActivityRequestMemoryFocusResult<ActivityObservation>;
    pub type ActivityWaitFocusResult =
        culprit_mssql::request_work::page_waits::focus::ActivityWaitFocusResult<ActivityObservation>;
    pub type MssqlDiagnosticFocus =
        culprit_mssql::focused_recipe::diagnostic::MssqlDiagnosticFocus<ActivityObservation>;
    pub type MssqlAgentJobsSnapshot = culprit_mssql::agent_jobs::MssqlAgentJobsSnapshot<culprit_core::Observation>;
}

pub use telemetry::{
    ActivityCompilationAdmissionFocusResult, ActivityRequestMemoryFocusResult, ActivityWaitFocusResult,
    CachedRuntimeRead, CleanupSnapshot, CompilationSnapshot, CompilerAdmissionSnapshot, CompilerWaiterObservation,
    CurrentExecutionPrerequisite, ExecutionGrantObservation, MssqlAgentJobsSnapshot, MssqlAnswer,
    MssqlCurrentExecutionProfilePoint, MssqlDiagnosticFocus, MssqlDiagnosticSignal, MssqlPageTaskHolder,
    MssqlPageTaskHolderPoint, MssqlPrerequisite, MssqlReadableSecondaryRecoveryPoint, MssqlWorkerRequest,
    MssqlWorkerStarvationPoint, PageTaskHolderFocus, PageTaskHolderObservation, PageWaitObservation, PageWaitSnapshot,
    PageWaitWriterCandidate, PageWaitWriterFocus, PageWaitWriterObservation, RecordedChangeCaptureHistories,
    RequestMemorySnapshot, StatementGrantSnapshot, StorageRead, TaskSpaceObservation, TaskSpaceSnapshot,
};

pub mod selections {
    use crate::telemetry::{
        ActivityRequestMemoryFocusResult, CollectionSelection, PageTaskHolderFocus, PageWaitWriterFocus,
        RecipeSelector, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryCollection,
    };
    use culprit_mssql::{
        plan_cache::memory::CacheEntryMemoryFocus, request_work::page_waits::capture::AskedRequests,
        resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
    };
    use culprit_mssql_portable::{
        plan::MssqlObjectIdentity,
        reports::{columnstore::MssqlColumnstoreTarget, full_text::MssqlFullTextPopulationTarget},
    };
    use culprit_protocol::{DiagnosticCaptureRef, NativeReadContext};

    pub fn table_memory_selection(target: impl Into<Box<MssqlObjectIdentity>>) -> CollectionSelection {
        culprit_mssql::selections::table_memory_selection(target)
    }

    pub fn columnstore_rowgroups_selection(target: impl Into<Box<MssqlColumnstoreTarget>>) -> CollectionSelection {
        culprit_mssql::selections::columnstore_rowgroups_selection(target)
    }

    pub fn full_text_populations_selection(
        target: impl Into<Box<MssqlFullTextPopulationTarget>>,
    ) -> CollectionSelection {
        culprit_mssql::selections::full_text_populations_selection(target)
    }

    pub fn cache_entry_memory_selection(focus: impl Into<Box<CacheEntryMemoryFocus>>) -> CollectionSelection {
        culprit_mssql::selections::cache_entry_memory_selection(focus)
    }

    pub fn page_wait_tasks_selection(
        activity: DiagnosticCaptureRef,
        original_context: impl Into<Box<NativeReadContext>>,
        original_requests: AskedRequests,
    ) -> CollectionSelection {
        culprit_mssql::selections::page_wait_tasks_selection(activity, original_context, original_requests)
    }

    pub fn page_wait_writers_selection(focus: impl Into<Box<PageWaitWriterFocus>>) -> CollectionSelection {
        culprit_mssql::selections::page_wait_writers_selection(focus)
    }

    pub fn page_task_holders_selection(focus: impl Into<Box<PageTaskHolderFocus>>) -> CollectionSelection {
        culprit_mssql::selections::page_task_holders_selection(focus)
    }

    pub fn resource_pool_settings_selection() -> CollectionSelection {
        culprit_mssql::selections::resource_pool_settings_selection()
    }

    pub const fn resource_pool_settings_selector() -> RecipeSelector {
        RecipeSelector::source(TelemetryCollection::Snapshot(SnapshotDataset::Settings), MSSQL_POOL_SETTINGS_SOURCE)
    }

    pub fn focused_request_memory(
        snapshot: StateSnapshotDescription,
        result: impl Into<Box<ActivityRequestMemoryFocusResult>>,
    ) -> SourceObservation {
        culprit_mssql::selections::focused_request_memory(snapshot, result)
    }
}

pub mod plan_capture {
    use crate::{bind_plan, telemetry::CollectionDescription};
    use culprit_model::error::Result;
    use culprit_mssql::plan_cache::definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition};
    use culprit_mssql_portable::plan::XmlFailure;
    use culprit_portable_roster::BuiltinPlan as Plan;

    pub fn parse(xml: &str) -> Result<Plan> {
        bind_plan(culprit_mssql::plan_capture::parse(xml)?)
    }

    pub fn parse_statement(xml: &str, query_hash: Option<&str>) -> Result<Plan> {
        bind_plan(culprit_mssql::plan_capture::parse_statement(xml, query_hash)?)
    }

    pub fn parse_native_statement(xml: &str, query_hash: Option<&str>) -> Result<Plan> {
        bind_plan(culprit_mssql::plan_capture::parse_native_statement(xml, query_hash)?)
    }

    pub fn parse_statement_observed(
        xml: &str,
        query_hash: Option<&str>,
        positioned: bool,
        observe: impl FnOnce(XmlFailure) + Send,
    ) -> Result<Plan> {
        bind_plan(culprit_mssql::plan_capture::parse_statement_observed(xml, query_hash, positioned, observe)?)
    }

    pub fn parse_cached_definition(definition: &MssqlCachedDefinition, source: &CollectionDescription) -> Result<Plan> {
        bind_plan(culprit_mssql::plan_capture::parse_cached_definition(definition, source)?)
    }

    pub fn parse_retained_definition(
        definition: &MssqlRetainedPlanDefinition,
        source: &CollectionDescription,
    ) -> Result<Plan> {
        bind_plan(culprit_mssql::plan_capture::parse_retained_definition(definition, source)?)
    }

    pub type RuntimeInputOperand<'a> =
        (&'a culprit_model::plan::PortablePlan, Option<&'a culprit_mssql_portable::plan::MssqlPlanFacts>);

    pub fn runtime_input_operands<'a>(
        a: &'a Plan,
        b: &'a Plan,
    ) -> (
        &'static culprit_model::plan::RuntimeInputs<culprit_mssql_portable::plan::MssqlPlanFacts>,
        RuntimeInputOperand<'a>,
        RuntimeInputOperand<'a>,
    ) {
        use culprit_portable_roster::BuiltinPlanExt;
        (
            &culprit_mssql_portable::plan::RUNTIME_INPUTS,
            (a.portable(), a.mssql_facts()),
            (b.portable(), b.mssql_facts()),
        )
    }
}

pub mod page_waits {
    use crate::telemetry::{ActivityObservation, CollectionDescription, PageWaitObservation};
    use culprit_model::{SourceOutcome, engine_access::EngineAccess, error::Result};
    use culprit_mssql::request_work::page_waits::report::PageWaitReport;

    pub type PageWaitActivityEvidence<'a> =
        culprit_mssql::request_work::page_waits::report::activity::PageWaitActivityEvidence<
            'a,
            CollectionDescription,
            ActivityObservation,
        >;

    pub fn explain(
        observations: &[&PageWaitObservation],
        source: Option<&SourceOutcome>,
        activity: Option<PageWaitActivityEvidence<'_>>,
        engine: EngineAccess,
    ) -> Result<PageWaitReport> {
        culprit_mssql::request_work::page_waits::report::explain(observations, source, activity, engine)
    }
}

pub mod ext {
    use crate::{EngineFact, MssqlFact, telemetry::*};
    use culprit_core::{IndexStat, ObservationBody, SnapshotDraft, TableStat};
    use culprit_model::identity::ScanReference;
    use culprit_mssql::{
        catalog::{
            index_operations::contention::{
                IndexContention,
                history::{IndexBaselines, IndexPopulation},
            },
            projection::{MssqlIndexExt, MssqlTableExt},
        },
        snapshot_facts::MssqlSnapshotFacts,
        suspect_pages::SuspectPagesRead,
    };

    pub use culprit_mssql::catalog::index_operations::contention::history::IndexBaselines as MssqlIndexBaselines;
    pub use culprit_mssql::host_ext::{MssqlInvestigationRowExt, MssqlInvestigationSourceExt, MssqlKeptQueryExt};

    pub trait MssqlSnapshotDraftExt {
        fn mssql(&self) -> Option<&MssqlSnapshotFacts>;
        fn mssql_mut(&mut self) -> Option<&mut MssqlSnapshotFacts>;
        fn mssql_suspect_pages(&self) -> Option<&SuspectPagesRead>;
        fn index_counters(&self) -> IndexPopulation<'_>;
        fn index_baselines_from(&self, previous: &Self) -> IndexBaselines;
    }

    impl MssqlSnapshotDraftExt for SnapshotDraft {
        fn mssql(&self) -> Option<&MssqlSnapshotFacts> {
            self.own()
        }

        fn mssql_mut(&mut self) -> Option<&mut MssqlSnapshotFacts> {
            self.own_mut()
        }

        fn mssql_suspect_pages(&self) -> Option<&SuspectPagesRead> {
            self.mssql()?.suspect_pages.as_ref()
        }

        fn index_counters(&self) -> IndexPopulation<'_> {
            let reference =
                if self.identity_names_this_database() { self.into() } else { ScanReference::dated(&self.taken_at) };
            IndexPopulation::from_scan(reference, self.indexes.iter().map(|index| (&index.base, index.contention())))
        }

        fn index_baselines_from(&self, previous: &Self) -> IndexBaselines {
            IndexBaselines::from_populations(&self.index_counters(), &previous.index_counters())
        }
    }

    pub trait MssqlTableStatExt {
        fn mssql(&self) -> Option<&MssqlTableExt>;
        fn mssql_mut(&mut self) -> Option<&mut MssqlTableExt>;
    }

    impl MssqlTableStatExt for TableStat {
        fn mssql(&self) -> Option<&MssqlTableExt> {
            self.own()
        }

        fn mssql_mut(&mut self) -> Option<&mut MssqlTableExt> {
            self.own_mut()
        }
    }

    pub trait MssqlIndexStatExt {
        fn mssql(&self) -> Option<&MssqlIndexExt>;
        fn mssql_mut(&mut self) -> Option<&mut MssqlIndexExt>;
        fn contention(&self) -> Option<&IndexContention> {
            self.mssql()?.contention.as_ref()
        }
        fn contention_mut(&mut self) -> Option<&mut IndexContention> {
            self.mssql_mut()?.contention.as_mut()
        }
    }

    impl MssqlIndexStatExt for IndexStat {
        fn mssql(&self) -> Option<&MssqlIndexExt> {
            self.own()
        }

        fn mssql_mut(&mut self) -> Option<&mut MssqlIndexExt> {
            self.own_mut()
        }
    }

    pub trait MssqlObservationBodyExt {
        fn page_wait(&self) -> Option<&PageWaitObservation>;
        fn execution_grant(&self) -> Option<&ExecutionGrantObservation>;
        fn task_allocation(&self) -> Option<&TaskSpaceObservation>;
    }

    impl MssqlObservationBodyExt for ObservationBody {
        fn page_wait(&self) -> Option<&PageWaitObservation> {
            match self {
                Self::Engine(EngineFact::Mssql(MssqlFact::PageWait(page))) => Some(page),
                _ => None,
            }
        }

        fn execution_grant(&self) -> Option<&ExecutionGrantObservation> {
            match self {
                Self::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))) => Some(grant),
                _ => None,
            }
        }

        fn task_allocation(&self) -> Option<&TaskSpaceObservation> {
            match self {
                Self::Engine(EngineFact::Mssql(MssqlFact::TaskSpace(point))) => Some(point),
                _ => None,
            }
        }
    }
}

pub use ext::{
    MssqlIndexStatExt, MssqlInvestigationRowExt, MssqlInvestigationSourceExt, MssqlKeptQueryExt,
    MssqlObservationBodyExt, MssqlSnapshotDraftExt, MssqlTableStatExt,
};

pub fn declaration() -> ProviderDeclaration {
    ProviderDeclaration {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        reads: culprit_mssql_provider::capture_recipes::DECLARED_READS,
        construction: ProviderConstructionPolicy::DeferredNativeWork,
        open: |spec, owner, context| Ok(Box::new(MssqlBinding::open(spec, owner, context)?)),
        recipes: recipes::declarations(),
        builtin_safety: Some(BuiltinSafety {
            component: component_version(),
            verifier: Arc::new(builtin_safety::verify),
        }),
        profile_selectors: recipes::profile_selectors(),
        cost_qualification: Some(CostQualification {
            open: |spec, owner, request| {
                MssqlBinding(MssqlProvider::new_in(spec, owner, None)?).qualification_source(request)
            },
            assess: crate::captures::assess_recipe_qualification,
        }),
    }
}

/// For the tests of other packages. The boundary guard keeps it out of every program.
#[cfg(feature = "test-support")]
pub mod test_support {
    /// Bind a driver that a test has built, such as one with a scripted server.
    pub fn bind(driver: super::MssqlProvider) -> Box<dyn super::Provider> {
        Box::new(super::MssqlBinding(driver))
    }
}

struct MssqlBinding(MssqlProvider);

impl MssqlBinding {
    fn open(spec: &ConnectionSpec, owner: Engine, context: ProviderReadContext) -> Result<Self> {
        let observer = context
            .is_observed()
            .then(|| -> Arc<dyn ReaderObserver<ReaderWork>> { Arc::new(ReadObservation(context.clone())) });
        let driver = MssqlProvider::new_in(spec, owner, observer)?;
        context.complete_reader_coverage();
        Ok(Self(driver))
    }
}

fn activity_approval(
    request: &CollectionRequest,
    admission: Option<&SourceProfileAdmission>,
) -> Result<Option<culprit_mssql_provider::ActivityApproval>> {
    admission
        .map(|admission| {
            let guard = admission.open_guard(request)?;
            crate::captures::activity_read_approval(guard, admission.builtin_policy(), builtin_safety::verify)
        })
        .transpose()
}

struct ReadObservation(ProviderReadContext);

impl ReaderObserver<ReaderWork> for ReadObservation {
    fn reader_started(&self, owner: Engine) -> ReaderObservation<ReaderWork> {
        let reader = self.0.reader(owner.id());
        let observer = reader.observer();
        ReaderObservation {
            checkpoint: Arc::new(move |queries, work| {
                let (source, setup) = work.map(|work: ReaderWork| (work.source, work.setup)).unwrap_or_default();
                observer.checkpoint(queries, source.map(Into::into));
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
    fn engine(&self) -> Engine {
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
        snapshot::bind(input, options)
    }
    async fn acquire_populations(&self, connection: &str, options: &SnapshotOptions) -> Result<PopulationAcquisition> {
        let input = self.0.read_populations(connection, options).await?;
        snapshot::bind_populations(input, options)
    }
    async fn lock_waits(&self) -> Result<ListedLocks> {
        self.0.lock_waits().await.map(|locks| locks.map_native(|never| match never {}))
    }
    async fn deadlocks_in(&self, since_hours: f64, _engine: EngineAccess) -> Result<DeadlockReport> {
        self.0.deadlocks(since_hours).await
    }
    async fn recorded_changes_in(&self, since: &str, _engine: EngineAccess) -> Result<Vec<ChangeEvent>> {
        self.0
            .recorded_changes(since)
            .await
            .map(|changes| changes.into_iter().map(ChangeEvent::from_catalog_change).collect())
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
        self.0.query_progress(session, with_plan).await.and_then(crate::captures::bind_progress)
    }
    async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
        self.0.stored_plan(query_id, plan_id).await?.map(bind_plan).transpose()
    }
    async fn last_actual_plan(&self, request: &RetainedActualPlanRequest) -> Result<RetainedActualPlan> {
        let retained = self.0.last_actual_plan(request).await?;
        Ok(RetainedActualPlan { plan: bind_plan(retained.plan)?, provenance: retained.provenance.into() })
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
        self.0.live().await.and_then(crate::captures::bind_live)
    }
    async fn live_with_database(&self) -> Result<(LiveState, Option<DatabaseIdentity>)> {
        let (live, database) = self.0.live_with_database().await?;
        Ok((crate::captures::bind_live(live)?, database))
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

#[async_trait::async_trait]
impl TelemetryProvider for MssqlBinding {
    fn idle_sessions(&self) -> Vec<culprit_protocol::lost_read::RecordedSession> {
        self.0.idle_sessions()
    }
    fn journal_sessions(&self, journal: std::sync::Arc<dyn culprit_protocol::lost_read::SessionJournal>) {
        self.0.journal_sessions(journal);
    }
    async fn check_lost_read(
        &self,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        self.0.lost_read(sessions).await
    }
    async fn telemetry_resources(
        &self,
        request: &culprit_protocol::ResourceDiscoveryRequest,
    ) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
        let resource = self.0.discover_resource(request.kind, &request.budget).await?;
        crate::captures::bind_resource_discovery(request, resource, recipes::collections_for)
    }
    fn telemetry_source(&self, input: TelemetryRequest<'_>) -> Result<Box<TelemetrySource>> {
        match input {
            TelemetryRequest::Ordinary(request) => {
                let (read, bounded) = recipes::ordinary(request)?;
                self.declared_source(read, &bounded, None)
            }
            TelemetryRequest::Profiled { request, profile } => {
                self.declared_source(recipes::profiled(request, profile)?, request, Some(profile))
            }
        }
    }
    async fn telemetry_definitions(
        &self,
        request: &culprit_protocol::query_definitions::hydration::BodyRequest,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<culprit_protocol::query_definitions::hydration::BodyBatch> {
        self.0.telemetry_definitions(request, profile).await
    }

    async fn telemetry_intervals(
        &self,
        request: &culprit_protocol::collector_fleet::IntervalDiscoveryRequest,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<culprit_protocol::collector_fleet::IntervalDiscoveryPage> {
        self.0.telemetry_intervals(request, profile).await
    }
}

#[cfg(test)]
mod tests {
    use culprit_protocol::SourceShutdown;

    use super::*;
    use culprit_protocol::provider_observation::{
        ProviderReadCoverage, ProviderReadDisposition, ProviderSetupAccounting,
    };
    use culprit_protocol::provider_observation::{ProviderReadKind, ProviderReaderDisposition};
    use culprit_provider_contract::ProviderReadObservation;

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
        let event = ChangeEvent::from_catalog_change(change.into_event());
        assert_eq!(event.id, "code:dbo.orderaudit:2020-02-02T15:00:00Z");
        assert_eq!(event.source, culprit_model::events::EventSource::Database);
        assert_eq!(event.action, Some(culprit_model::events::EventAction::Changed));
        assert_eq!(event.table, Some(culprit_model::events::EventTable::new("sales", "Orders")));
        assert_eq!(event.object.as_deref(), Some("OrderAudit"));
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

#[cfg(test)]
mod native_captures;

#[cfg(test)]
mod refused_connection;
#[cfg(test)]
mod relational_inputs;
