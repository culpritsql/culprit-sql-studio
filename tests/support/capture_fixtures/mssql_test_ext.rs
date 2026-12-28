//! Test-only SQL Server fact, telemetry, plan-capture, and baseline helpers shared by offline capture fixtures.

use culprit_core::{
    IndexStat, ObservationBody, SnapshotDraft, TableStat,
    facts::EngineFact,
    telemetry::{
        ActivityObservation, ActivityRequestFocus, ActivityWaitFocus, CapturedOperationalRead, CollectionDescription,
        CollectionSelection, DiagnosticEpisode, DiagnosticFocus, EngineFocus, RecipeSelector, SnapshotDataset,
        SourceObservation, StateSnapshotDescription, TelemetryCollection,
    },
};
use culprit_model::identity::ScanReference;
use culprit_mssql::{
    catalog::{
        index_operations::contention::{
            IndexContention,
            history::{IndexBaselines, IndexPopulation},
        },
        projection::{MssqlIndexExt, MssqlTableExt},
    },
    plan_cache::memory::CacheEntryMemoryFocus,
    request_work::page_waits::capture::AskedRequests,
    resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
    snapshot_facts::MssqlSnapshotFacts,
    suspect_pages::SuspectPagesRead,
};
use culprit_mssql_portable::{
    plan::MssqlObjectIdentity,
    reports::{columnstore::MssqlColumnstoreTarget, full_text::MssqlFullTextPopulationTarget},
};
use culprit_protocol::{DiagnosticCaptureRef, NativeReadContext};

pub type MssqlFact =
    culprit_mssql::facts::MssqlFact<ActivityObservation, CollectionDescription, culprit_core::Observation>;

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
pub use culprit_mssql::host_ext::MssqlKeptQueryExt;
pub mod output_grant_retention {
    pub use culprit_mssql::source_read::output_grant::explain_captured as explain;
}
pub use culprit_mssql::resources::space::read::StorageRead;
pub type TaskSpaceObservation = culprit_mssql::request_work::task_space::TaskSpaceObservation<ActivityObservation>;
pub type TaskSpaceSnapshot = culprit_mssql::request_work::task_space::TaskSpaceSnapshot<ActivityObservation>;
pub type MssqlReadableSecondaryRecoveryPoint = culprit_protocol::secondary_recovery::SecondaryRecoveryPoint<
    ActivityRequestFocus,
    culprit_mssql::replication::recovery::MssqlRecoveryEndpoint,
>;
pub type MssqlAnswer = culprit_mssql::source_read::MssqlAnswer;
pub type MssqlPrerequisite = culprit_mssql::source_read::MssqlPrerequisite<ActivityObservation>;
pub type CurrentExecutionPrerequisite = culprit_mssql::source_read::CurrentExecutionPrerequisite<ActivityObservation>;
pub type ActivityCompilationAdmissionFocusResult =
    culprit_mssql::request_work::compiler::focus::ActivityCompilationAdmissionFocusResult<ActivityObservation>;
pub type ActivityRequestMemoryFocusResult =
    culprit_mssql::request_work::memory::focused::ActivityRequestMemoryFocusResult<ActivityObservation>;
pub type ActivityWaitFocusResult =
    culprit_mssql::request_work::page_waits::focus::ActivityWaitFocusResult<ActivityObservation>;
pub type MssqlDiagnosticFocus = culprit_mssql::focused_recipe::diagnostic::MssqlDiagnosticFocus<ActivityObservation>;
pub type MssqlAgentJobsSnapshot = culprit_mssql::agent_jobs::MssqlAgentJobsSnapshot<culprit_core::Observation>;

pub fn bind_mssql_plan(
    plan: culprit_model::plan::PlanWire<culprit_mssql_portable::plan::MssqlPlanFacts>,
) -> culprit_model::Result<culprit_portable_roster::BuiltinPlan> {
    if plan.engine_id() != &culprit_mssql_portable::ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    culprit_portable_roster::lift_plan(plan)
}

pub mod mssql_plan_capture {
    use super::{CollectionDescription, bind_mssql_plan};
    use culprit_model::error::Result;
    use culprit_mssql::plan_cache::definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition};
    use culprit_mssql_portable::plan::XmlFailure;
    use culprit_portable_roster::BuiltinPlan as Plan;

    pub fn parse(xml: &str) -> Result<Plan> {
        bind_mssql_plan(culprit_mssql::plan_capture::parse(xml)?)
    }

    pub fn parse_statement(xml: &str, query_hash: Option<&str>) -> Result<Plan> {
        bind_mssql_plan(culprit_mssql::plan_capture::parse_statement(xml, query_hash)?)
    }

    pub fn parse_native_statement(xml: &str, query_hash: Option<&str>) -> Result<Plan> {
        bind_mssql_plan(culprit_mssql::plan_capture::parse_native_statement(xml, query_hash)?)
    }

    pub fn parse_statement_observed(
        xml: &str,
        query_hash: Option<&str>,
        positioned: bool,
        observe: impl FnOnce(XmlFailure) + Send,
    ) -> Result<Plan> {
        bind_mssql_plan(culprit_mssql::plan_capture::parse_statement_observed(xml, query_hash, positioned, observe)?)
    }

    pub fn parse_cached_definition(definition: &MssqlCachedDefinition, source: &CollectionDescription) -> Result<Plan> {
        bind_mssql_plan(culprit_mssql::plan_capture::parse_cached_definition(definition, source)?)
    }

    pub fn parse_retained_definition(
        definition: &MssqlRetainedPlanDefinition,
        source: &CollectionDescription,
    ) -> Result<Plan> {
        bind_mssql_plan(culprit_mssql::plan_capture::parse_retained_definition(definition, source)?)
    }

    pub fn runtime_input_pair<'a>(a: &'a Plan, b: &'a Plan) -> culprit_plans::plan_compare::NativeRuntimeInputPair<'a> {
        use culprit_portable_roster::BuiltinPlanExt;
        culprit_mssql::plan_capture::runtime_input_pair(
            (a.portable(), a.mssql_facts()),
            (b.portable(), b.mssql_facts()),
        )
    }
}

pub trait SnapshotMssqlTestExt {
    fn mssql(&self) -> Option<&MssqlSnapshotFacts>;
    fn mssql_mut(&mut self) -> Option<&mut MssqlSnapshotFacts>;
    fn mssql_suspect_pages(&self) -> Option<&SuspectPagesRead>;
    fn index_counters(&self) -> IndexPopulation<'_>;
    fn index_baselines_from(&self, previous: &Self) -> IndexBaselines;
}

impl SnapshotMssqlTestExt for SnapshotDraft {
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

pub trait TableMssqlTestExt {
    fn mssql(&self) -> Option<&MssqlTableExt>;
    fn mssql_mut(&mut self) -> Option<&mut MssqlTableExt>;
}

impl TableMssqlTestExt for TableStat {
    fn mssql(&self) -> Option<&MssqlTableExt> {
        self.own()
    }

    fn mssql_mut(&mut self) -> Option<&mut MssqlTableExt> {
        self.own_mut()
    }
}

pub trait IndexMssqlTestExt {
    fn mssql(&self) -> Option<&MssqlIndexExt>;
    fn mssql_mut(&mut self) -> Option<&mut MssqlIndexExt>;
    fn contention(&self) -> Option<&IndexContention>;
    fn contention_mut(&mut self) -> Option<&mut IndexContention>;
}

impl IndexMssqlTestExt for IndexStat {
    fn mssql(&self) -> Option<&MssqlIndexExt> {
        self.own()
    }

    fn mssql_mut(&mut self) -> Option<&mut MssqlIndexExt> {
        self.own_mut()
    }

    fn contention(&self) -> Option<&IndexContention> {
        self.mssql()?.contention.as_ref()
    }

    fn contention_mut(&mut self) -> Option<&mut IndexContention> {
        self.mssql_mut()?.contention.as_mut()
    }
}

pub trait IndexContentionMssqlTestExt {
    fn into_native(self) -> culprit_core::NativeIndexFacts;
}

impl IndexContentionMssqlTestExt for IndexContention {
    fn into_native(self) -> culprit_core::NativeIndexFacts {
        native_index_contention(self)
    }
}

pub fn native_index_contention(contention: IndexContention) -> culprit_core::NativeIndexFacts {
    MssqlIndexExt::from(contention).into()
}

pub fn focused_request_memory(
    snapshot: StateSnapshotDescription,
    result: impl Into<Box<ActivityRequestMemoryFocusResult>>,
) -> SourceObservation {
    culprit_mssql::selections::focused_request_memory(snapshot, result)
}

pub trait CollectionDescriptionMssqlTestExt {
    fn focused_request_memory_result(&self) -> Option<(&StateSnapshotDescription, &ActivityRequestMemoryFocusResult)>;
    fn focused_page_wait(&self) -> Option<&ActivityWaitFocusResult>;
    fn page_wait_writer_focus(&self) -> Option<&PageWaitWriterFocus>;
    fn page_task_holder_focus(&self) -> Option<&PageTaskHolderFocus>;
    fn focused_compilation_admission(&self) -> Option<&ActivityCompilationAdmissionFocusResult>;
}

impl CollectionDescriptionMssqlTestExt for CollectionDescription {
    fn focused_request_memory_result(&self) -> Option<(&StateSnapshotDescription, &ActivityRequestMemoryFocusResult)> {
        match &self.observation {
            SourceObservation::Snapshot {
                snapshot,
                header: None,
                scope: Some(EngineFact::Mssql(MssqlFact::FocusedRequestMemoryScope { result })),
            } => Some((snapshot, result)),
            _ => None,
        }
    }

    fn focused_page_wait(&self) -> Option<&ActivityWaitFocusResult> {
        let SourceObservation::Snapshot { header: None, scope: Some(EngineFact::Mssql(fact)), .. } = &self.observation
        else {
            return None;
        };
        let result = fact.page_wait_focus_result()?;
        fact.snapshot_scope_covers_request(self.observation.snapshot()?).then_some(result)
    }

    fn page_wait_writer_focus(&self) -> Option<&PageWaitWriterFocus> {
        match &self.observation {
            SourceObservation::Snapshot {
                header: None,
                scope: Some(EngineFact::Mssql(MssqlFact::PageWaitWritersScope { focus, .. })),
                ..
            } => Some(focus),
            _ => None,
        }
    }

    fn page_task_holder_focus(&self) -> Option<&PageTaskHolderFocus> {
        match &self.observation {
            SourceObservation::Snapshot {
                header: None,
                scope: Some(EngineFact::Mssql(MssqlFact::PageTaskHoldersScope { focus, .. })),
                ..
            } => Some(focus),
            _ => None,
        }
    }

    fn focused_compilation_admission(&self) -> Option<&ActivityCompilationAdmissionFocusResult> {
        match &self.observation {
            SourceObservation::Snapshot {
                header: None,
                scope: Some(EngineFact::Mssql(MssqlFact::FocusedCompilationAdmissionScope { result })),
                ..
            } => Some(result),
            _ => None,
        }
    }
}

pub trait DiagnosticFocusMssqlTestExt {
    fn page_wait(&self) -> Option<&ActivityWaitFocus>;
}

impl DiagnosticFocusMssqlTestExt for DiagnosticFocus {
    fn page_wait(&self) -> Option<&ActivityWaitFocus> {
        match self {
            Self::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::PageWait { focus, .. })) => Some(focus),
            Self::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::PageWaitWriters { focus })) => Some(&focus.waiter),
            _ => None,
        }
    }
}

pub trait ActivityWaitFocusMssqlTestExt {
    fn into_diagnostic_focus(self) -> DiagnosticFocus;
}

impl ActivityWaitFocusMssqlTestExt for ActivityWaitFocus {
    fn into_diagnostic_focus(self) -> DiagnosticFocus {
        DiagnosticFocus::own(MssqlDiagnosticFocus::PageWait { focus: Box::new(self), waiters: None })
    }
}

pub trait DiagnosticEpisodeMssqlTestExt {
    fn matches_page_wait_focus(&self, focus: &ActivityWaitFocus) -> bool;
    fn matches_page_wait_writer_focus(&self, focus: &PageWaitWriterFocus) -> bool;
    fn matches_page_task_holder_focus(&self, focus: &PageTaskHolderFocus) -> bool;
    fn matches_compilation_admission_focus(&self, focus: &ActivityRequestFocus) -> bool;
}

impl DiagnosticEpisodeMssqlTestExt for DiagnosticEpisode {
    fn matches_page_wait_focus(&self, focus: &ActivityWaitFocus) -> bool {
        culprit_mssql::own_focus::asks_about_page(self, focus) && self.is_valid()
    }

    fn matches_page_wait_writer_focus(&self, focus: &PageWaitWriterFocus) -> bool {
        culprit_mssql::own_focus::asks_about_writers(self, focus) && self.is_valid()
    }

    fn matches_page_task_holder_focus(&self, focus: &PageTaskHolderFocus) -> bool {
        culprit_mssql::own_focus::asks_about_holders(self, focus) && self.is_valid()
    }

    fn matches_compilation_admission_focus(&self, focus: &ActivityRequestFocus) -> bool {
        culprit_mssql::own_focus::asks_about_compiling(self, focus) && self.is_valid()
    }
}

pub trait ObservationBodyMssqlTestExt {
    fn page_wait(&self) -> Option<&PageWaitObservation>;
    fn execution_grant(&self) -> Option<&ExecutionGrantObservation>;
    fn task_allocation(&self) -> Option<&TaskSpaceObservation>;
}

impl ObservationBodyMssqlTestExt for ObservationBody {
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

pub fn table_memory_selection(target: impl Into<Box<MssqlObjectIdentity>>) -> CollectionSelection {
    culprit_mssql::selections::table_memory_selection(target)
}

pub fn columnstore_rowgroups_selection(target: impl Into<Box<MssqlColumnstoreTarget>>) -> CollectionSelection {
    culprit_mssql::selections::columnstore_rowgroups_selection(target)
}

pub fn full_text_populations_selection(target: impl Into<Box<MssqlFullTextPopulationTarget>>) -> CollectionSelection {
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
