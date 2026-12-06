//! One source-owned catalog drives both declarations and native construction. A declaration is not live
//! availability or a production cost qualification, and no constructor performs native work.
use super::*;
use culprit_core::telemetry::*;
use culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind;
use culprit_mssql_knowledge::read_sources;
use culprit_mssql_knowledge::{catalog::capture::CatalogRead, plan_capture::cache::CacheRead};

type OpenSource = fn(Arc<Pool>, &CollectionRequest, String, u16) -> Result<Box<dyn TelemetrySource>>;
#[derive(Clone, Copy)]
enum Constructor {
    QueryHistory,
    ResourceHistory,
    ManagedInstance,
    Deadlocks,
    Logical(crate::LogicalRead),
    Cache(CacheRead),
    Catalog(CatalogRead),
    Frozen(MssqlFrozenKind),
    Registered(OpenSource),
}

/// The registry has checked the subject, selection and budget before either reader can be constructed.
pub enum MssqlCollectionPlan {
    QueryHistory(HistorySelection),
    ResourceHistory(ResourceHistorySelection),
    ManagedInstance(ManagedInstanceSelection),
    Deadlocks(DeadlockSelection),
    Logical(crate::LogicalRead, CollectionRequest),
    Cache(CacheRead, CollectionRequest),
    Catalog(CatalogRead, CollectionRequest),
    Frozen(MssqlFrozenKind, CollectionRequest),
    Registered(RegisteredCollection),
}

#[derive(Clone, Copy)]
pub enum MssqlFrozenKind {
    Counters(culprit_mssql_knowledge::resources::counter_capture::CounterRead),
    Processor(culprit_mssql_knowledge::resources::processor_capture::ProcessorRead),
    LocalPoint(culprit_mssql_knowledge::local_point::LocalPoint),
    Settings,
    ColumnstoreRowgroups,
    FullTextPopulations,
    TableMemory,
    PoolSettings,
    MissingIndexes,
    CacheEntryMemory,
    QueryPlan(crate::QueryPlanPoint),
    Cleanup,
    BackupHistory,
    ExtendedEvents,
    ChangeCapture(culprit_mssql_knowledge::operations::change_capture::MssqlChangeCaptureFamily),
    Replication,
    AgentJobs,
    CompilerAdmission,
    CurrentRequestWork,
    CurrentExecutionProfile,
    ReadableSecondaryRecovery,
    WorkerStarvation,
    RequestMemory,
    TaskSpace,
    PagePopulation,
    PageHolders,
    PageWriters,
    Census,
    Blocking,
}

pub struct RegisteredCollection {
    open: OpenSource,
    request: CollectionRequest,
}

impl RegisteredCollection {
    pub(crate) fn open(self, pool: Arc<Pool>, host: String, port: u16) -> Result<Box<dyn TelemetrySource>> {
        (self.open)(pool, &self.request, host, port)
    }
}
type BoundBudget = fn(&CollectionBudget) -> CollectionBudget;

struct Registration {
    id: &'static str,
    version: u32,
    purpose: RecipePurpose,
    selector: RecipeSelector,
    subjects: &'static [RecipeSubject],
    editions: &'static [i64],
    budget: BoundBudget,
    constructor: Constructor,
}
impl Registration {
    const fn query_plan(id: &'static str, point: crate::QueryPlanPoint) -> Self {
        Self::new(
            id,
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(point.dataset()))),
            Constructor::Frozen(MssqlFrozenKind::QueryPlan(point)),
        )
    }
    const fn logical(id: &'static str, read: crate::LogicalRead) -> Self {
        Self::new(
            id,
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(read.dataset()))),
            Constructor::Logical(read),
        )
    }
    const fn cache(id: &'static str, read: CacheRead) -> Self {
        Self::new(
            id,
            RecipeSelector::Collection(TelemetryCollection::Snapshot(culprit_core::facts::mssql::cache_dataset(read))),
            Constructor::Cache(read),
        )
    }
    const fn catalog(id: &'static str, read: CatalogRead) -> Self {
        Self::new(
            id,
            RecipeSelector::Collection(TelemetryCollection::Snapshot(culprit_core::facts::mssql::catalog_dataset(
                read,
            ))),
            Constructor::Catalog(read),
        )
    }
    const fn database(id: &'static str, selector: RecipeSelector, open: OpenSource) -> Self {
        Self::new(id, selector, Constructor::Registered(open))
    }

    const fn new(id: &'static str, selector: RecipeSelector, constructor: Constructor) -> Self {
        Self {
            id,
            version: 1,
            purpose: RecipePurpose::Investigation,
            selector,
            subjects: &[RecipeSubject::Database],
            editions: &[],
            budget: Clone::clone,
            constructor,
        }
    }
    const fn baseline(mut self) -> Self {
        self.purpose = RecipePurpose::Baseline;
        self
    }
    const fn version(mut self, version: u32) -> Self {
        self.version = version;
        self
    }
    const fn shared(mut self, subjects: &'static [RecipeSubject]) -> Self {
        self.subjects = subjects;
        self
    }
    const fn bounded(mut self, budget: BoundBudget) -> Self {
        self.budget = budget;
        self
    }
    const fn on_editions(mut self, editions: &'static [i64]) -> Self {
        self.editions = editions;
        self
    }
    fn descriptor(&self) -> RecipeDescriptor {
        let budget = self.native_budget();
        RecipeDescriptor {
            id: self.id.into(),
            version: self.version,
            purpose: self.purpose,
            selector: self.selector.clone(),
            subjects: self.subjects.to_vec(),
            admission: crate::builtin_safety::policy(self.id, self.version, self.selector.clone(), &budget)
                .map(|policy| RecipeAdmission::BuiltinSafety(Box::new(policy)))
                .unwrap_or(RecipeAdmission::Unqualified),
            budget,
        }
    }
    fn native_budget(&self) -> CollectionBudget {
        (self.budget)(&CollectionBudget::upper_limits())
    }
    fn accepts(&self, request: &CollectionRequest) -> bool {
        let provider_matches = match &request.subject {
            CollectionSubject::Database => true,
            CollectionSubject::ConfiguredConnection { .. } => false,
            CollectionSubject::Shared { resource } => resource.engine == culprit_mssql_knowledge::ID,
        };
        provider_matches
            && self.selector.matches(request)
            && self.subjects.iter().any(|subject| subject.accepts(&request.subject))
    }
    fn bounded_request(&self, request: &CollectionRequest) -> CollectionRequest {
        let mut request = request.clone();
        request.budget = request.budget.intersection(&self.native_budget());
        request
    }
}

const SUSPECT_RECIPE: culprit_mssql_knowledge::declared_read::CaptureRecipe<
    culprit_mssql_knowledge::suspect_pages::SuspectPages,
> = culprit_mssql_knowledge::suspect_pages::READ.recipe;
const SUSPECT_EDITIONS: &[i64] = &{
    let mut editions = [0; SUSPECT_RECIPE.editions.len()];
    let mut index = 0;
    while index < editions.len() {
        editions[index] = SUSPECT_RECIPE.editions[index] as i64;
        index += 1;
    }
    editions
};
macro_rules! state {
    ($id:expr, $dataset:expr) => {
        Registration::database(
            $id,
            RecipeSelector::Collection(TelemetryCollection::Snapshot($dataset)),
            |pool, request, host, port| Ok(Box::new(state::StateSource::new(pool, request, host, port)?)),
        )
    };
}

const REGISTRATIONS: &[Registration] = &[
    Registration::new(
        read_sources::replication::READABLE_SECONDARY_RECOVERY_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::ReadableSecondaryRecovery)),
        Constructor::Frozen(MssqlFrozenKind::ReadableSecondaryRecovery),
    )
    .on_editions(&[3])
    .bounded(readable_secondary_recovery::bounded_budget)
    .version(read_sources::replication::READABLE_SECONDARY_RECOVERY_RECIPE.version),
    Registration::new(
        "mssql.current-execution-profile",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::CurrentExecutionProfile,
        ))),
        Constructor::Frozen(MssqlFrozenKind::CurrentExecutionProfile),
    )
    .version(3)
    .on_editions(&[2, 3, 4, 5, 8])
    .bounded(current_execution_profile::bounded_budget),
    Registration::new(
        "mssql.worker-starvation",
        SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector(),
        Constructor::Frozen(MssqlFrozenKind::WorkerStarvation),
    )
    .shared(&[
        RecipeSubject::Database,
        RecipeSubject::Shared(SharedResourceKind::Instance),
        RecipeSubject::Shared(SharedResourceKind::Node),
    ])
    .on_editions(&[2, 3, 4, 5, 8])
    .bounded(worker_starvation::bounded_budget),
    Registration::new(
        "mssql.database-performance-counters",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::DatabasePerformanceCounters,
        ))),
        Constructor::Frozen(MssqlFrozenKind::LocalPoint(
            culprit_mssql_knowledge::local_point::LocalPoint::DatabasePerformanceCounters,
        )),
    )
    .on_editions(&[2, 3, 4])
    .bounded(culprit_mssql_knowledge::local_point::database_counter_budget)
    .version(3),
    Registration::new(
        SUSPECT_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::SuspectPages))),
        Constructor::Frozen(MssqlFrozenKind::LocalPoint(
            culprit_mssql_knowledge::local_point::LocalPoint::SuspectPages,
        )),
    )
    .on_editions(SUSPECT_EDITIONS)
    .bounded(|requested| culprit_mssql_knowledge::local_point::LocalPoint::SuspectPages.budget(requested))
    .version(SUSPECT_RECIPE.version),
    Registration::new(
        "mssql.agent-jobs",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Jobs)),
        Constructor::Frozen(MssqlFrozenKind::AgentJobs),
    )
    .shared(&[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)])
    .bounded(crate::jobs::collection_budget)
    .version(2),
    Registration::logical("mssql.hyperscale-log-components", crate::LogicalRead::HyperscaleLogComponents)
        .bounded(hyperscale_log_components::bounded_budget)
        .on_editions(&[5])
        .version(4),
    Registration::new(
        read_sources::query_store::QUERY_HISTORY_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::QueryHistory),
        Constructor::QueryHistory,
    )
    .baseline()
    .version(read_sources::query_store::QUERY_HISTORY_RECIPE.version),
    Registration::new(
        read_sources::resources::RESOURCE_HISTORY_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::ResourceHistory),
        Constructor::ResourceHistory,
    )
    .baseline()
    .version(read_sources::resources::RESOURCE_HISTORY_RECIPE.version),
    Registration::new(
        read_sources::resources::MANAGED_INSTANCE_RESOURCE_HISTORY_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::ResourceHistory),
        Constructor::ManagedInstance,
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(&[crate::probe::ENGINE_EDITION_MANAGED_INSTANCE])
    .bounded(culprit_mssql_knowledge::resources::managed_instance::bounded_budget)
    .version(read_sources::resources::MANAGED_INSTANCE_RESOURCE_HISTORY_RECIPE.version),
    Registration::new(
        read_sources::resources::POOL_RESOURCE_HISTORY_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::ResourceHistory),
        Constructor::ResourceHistory,
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Pool)])
    .baseline()
    .version(read_sources::resources::POOL_RESOURCE_HISTORY_RECIPE.version),
    Registration::new(
        "mssql.deadlock-history",
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory),
        Constructor::Deadlocks,
    )
    .bounded(events::database_budget)
    .baseline()
    .version(3),
    Registration::new(
        "mssql.system-health-deadlocks",
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory),
        Constructor::Deadlocks,
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(crate::instance::SUPPORTED_EDITIONS)
    .bounded(events::shared_budget)
    .baseline()
    .version(3),
    Registration::new(
        read_sources::activity::ACTIVITY_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Activity),
        Constructor::Frozen(MssqlFrozenKind::Census),
    )
    .bounded(activity::bounded_budget)
    .baseline()
    .version(read_sources::activity::ACTIVITY_RECIPE.version),
    Registration::new(
        read_sources::activity::INSTANCE_ACTIVITY_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Activity),
        Constructor::Frozen(MssqlFrozenKind::Census),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(crate::instance::SUPPORTED_EDITIONS)
    .bounded(activity::bounded_budget)
    .baseline()
    .version(read_sources::activity::INSTANCE_ACTIVITY_RECIPE.version),
    Registration::new(
        read_sources::activity::BLOCKING_RECIPE.id,
        RecipeSelector::Focused(FocusedRecipeKind::Blocking),
        Constructor::Frozen(MssqlFrozenKind::Blocking),
    )
    .on_editions(&[3])
    .bounded(blocking::bounded_budget)
    .version(read_sources::activity::BLOCKING_RECIPE.version),
    Registration::new(
        read_sources::activity::PAGE_WAIT_TARGETS_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::PageWaitTargets,
        ))),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    )
    .bounded(page_waits::bounded_budget)
    .version(read_sources::activity::PAGE_WAIT_TARGETS_RECIPE.version),
    Registration::new(
        read_sources::activity::PAGE_WAIT_TASKS_RECIPE.id,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitTasks)),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    )
    .bounded(page_waits::bounded_budget)
    .version(read_sources::activity::PAGE_WAIT_TASKS_RECIPE.version),
    Registration::new(
        read_sources::activity::SHARED_TEMPDB_PAGE_WAIT_TARGETS_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::PageWaitTargets,
        ))),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .bounded(page_waits::bounded_budget)
    .version(read_sources::activity::SHARED_TEMPDB_PAGE_WAIT_TARGETS_RECIPE.version),
    Registration::new(
        "mssql.focused-page-wait",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait)),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    )
    .bounded(page_waits::focused_budget)
    .version(4),
    Registration::new(
        "mssql.focused-page-task-holders",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageTaskHolders)),
        Constructor::Frozen(MssqlFrozenKind::PageHolders),
    )
    .bounded(page_waits::holder_budget)
    .version(4),
    Registration::new(
        "mssql.focused-page-wait-writers",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitWriters)),
        Constructor::Frozen(MssqlFrozenKind::PageWriters),
    )
    .bounded(page_waits::writer_budget)
    .version(5),
    Registration::new(
        "mssql.focused-shared-tempdb-page-wait",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait)),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .bounded(page_waits::focused_budget)
    .version(5),
    Registration::new(
        "mssql.focused-compiler-admission",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CompilationAdmission)),
        Constructor::Frozen(MssqlFrozenKind::CompilerAdmission),
    )
    .bounded(compiler_admission::focused_budget)
    .version(4),
    Registration::new(
        "mssql.focused-shared-compiler-admission",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CompilationAdmission)),
        Constructor::Frozen(MssqlFrozenKind::CompilerAdmission),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .bounded(compiler_admission::focused_budget)
    .version(4),
    Registration::new(
        "mssql.current-request-memory",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::CurrentRequestMemory,
        ))),
        Constructor::Frozen(MssqlFrozenKind::RequestMemory),
    )
    .bounded(request_memory::bounded_budget)
    .version(7),
    Registration::new(
        "mssql.current-request-work",
        RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
        Constructor::Frozen(MssqlFrozenKind::CurrentRequestWork),
    )
    .bounded(current_request_work::bounded_budget)
    .version(2),
    Registration::new(
        "mssql.focused-request-memory",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::RequestMemory)),
        Constructor::Frozen(MssqlFrozenKind::RequestMemory),
    )
    .bounded(request_memory::bounded_budget)
    .version(7),
    Registration::new(
        "mssql.cache-entry-memory",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CacheEntryMemory)),
        Constructor::Frozen(MssqlFrozenKind::CacheEntryMemory),
    )
    .bounded(cache_entry_memory::bounded_budget)
    .version(3),
    Registration::new(
        "mssql.task-space",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::TaskSpace))),
        Constructor::Frozen(MssqlFrozenKind::TaskSpace),
    )
    .bounded(task_space::bounded_budget)
    .version(6),
    Registration::new(
        "mssql.cleanup",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Cleanup)),
        Constructor::Frozen(MssqlFrozenKind::Cleanup),
    )
    .bounded(cleanup::bounded_budget)
    .on_editions(&[2, 3, 4, 5, 8])
    .baseline()
    .version(5),
    Registration::new(
        "mssql.table-memory",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::TableMemory)),
        Constructor::Frozen(MssqlFrozenKind::TableMemory),
    )
    .bounded(table_memory::bounded_budget)
    .version(2),
    Registration::new(
        "mssql.columnstore-rowgroups",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::ColumnstoreRowgroups)),
        Constructor::Frozen(MssqlFrozenKind::ColumnstoreRowgroups),
    )
    .bounded(columnstore_rowgroups::bounded_budget)
    .version(3),
    Registration::new(
        "mssql.full-text-populations",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::FullTextPopulations)),
        Constructor::Frozen(MssqlFrozenKind::FullTextPopulations),
    )
    .bounded(full_text_populations::bounded_budget)
    .version(2),
    Registration::new(
        "mssql.cdc",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::Cdc))),
        Constructor::Frozen(MssqlFrozenKind::ChangeCapture(
            culprit_mssql_knowledge::operations::change_capture::MssqlChangeCaptureFamily::Cdc,
        )),
    )
    .bounded(change_capture::bounded_budget)
    .version(3),
    Registration::new(
        "mssql.change-feed",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::ChangeFeed))),
        Constructor::Frozen(MssqlFrozenKind::ChangeCapture(
            culprit_mssql_knowledge::operations::change_capture::MssqlChangeCaptureFamily::ChangeFeed,
        )),
    )
    .bounded(change_capture::bounded_budget)
    .version(2),
    Registration::new(
        "mssql.backup-history",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::BackupHistory))),
        Constructor::Frozen(MssqlFrozenKind::BackupHistory),
    )
    .bounded(backup_history::bounded_budget)
    .on_editions(&[2, 3, 4, 5, 8])
    .version(3),
    state!("mssql.operational", SnapshotDataset::Operational)
        .bounded(state::operational_budget)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .version(13),
    Registration::new(
        "mssql.process-cpu",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::ProcessCpu))),
        Constructor::Frozen(MssqlFrozenKind::Processor(
            culprit_mssql_knowledge::resources::processor_capture::ProcessorRead::ProcessCpu,
        )),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(&[2, 3, 4])
    .bounded(|budget| culprit_mssql_knowledge::resources::processor_capture::ProcessorRead::ProcessCpu.budget(budget)),
    Registration::new(
        "mssql.numa-nodes",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::NumaNodes))),
        Constructor::Frozen(MssqlFrozenKind::Processor(
            culprit_mssql_knowledge::resources::processor_capture::ProcessorRead::NumaNodes,
        )),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(crate::instance::SUPPORTED_EDITIONS)
    .bounded(|budget| culprit_mssql_knowledge::resources::processor_capture::ProcessorRead::NumaNodes.budget(budget)),
    state!("mssql.pool-operational", SnapshotDataset::Operational)
        .baseline()
        .shared(&[RecipeSubject::Shared(SharedResourceKind::Pool)])
        .on_editions(&[crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE])
        .bounded(state::pool_operational_budget)
        .version(2),
    state!("mssql.shared-operational", SnapshotDataset::Operational)
        .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
        .bounded(state::operational_budget)
        .baseline()
        .version(13),
    Registration::new(
        "mssql.memory-failures",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::MemoryFailures))),
        Constructor::Frozen(MssqlFrozenKind::Counters(
            culprit_mssql_knowledge::resources::counter_capture::CounterRead::MemoryFailures,
        )),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance), RecipeSubject::Shared(SharedResourceKind::Pool)])
    .bounded(counter_capture::memory_failure_budget)
    .on_editions(&[crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE, crate::probe::ENGINE_EDITION_MANAGED_INSTANCE])
    .baseline()
    .version(3),
    Registration::new(
        "mssql.native-failures",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures)),
        Constructor::Frozen(MssqlFrozenKind::ExtendedEvents),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(crate::instance::SUPPORTED_EDITIONS)
    .bounded(crate::native_failures::collection_budget),
    Registration::new(
        "mssql.database-native-failures",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures)),
        Constructor::Frozen(MssqlFrozenKind::ExtendedEvents),
    )
    .on_editions(&[crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(crate::native_failures::collection_budget),
    Registration::query_plan(
        read_sources::query_store::PLAN_CACHE_SUMMARY_RECIPE.id,
        crate::QueryPlanPoint::CacheSummary,
    )
    .baseline()
    .version(read_sources::query_store::PLAN_CACHE_SUMMARY_RECIPE.version),
    Registration::new(
        read_sources::catalog::MISSING_INDEXES_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::MissingIndexes))),
        Constructor::Frozen(MssqlFrozenKind::MissingIndexes),
    )
    .baseline()
    .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
    .bounded(streamed::catalog_budget)
    .version(read_sources::catalog::MISSING_INDEXES_RECIPE.version),
    Registration::query_plan("mssql.tuning", crate::QueryPlanPoint::Tuning)
        .bounded(query_plan::tuning_budget)
        .version(4),
    Registration::new(
        "mssql.pool-wait-counters",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::WaitCounters))),
        Constructor::Frozen(MssqlFrozenKind::Counters(
            culprit_mssql_knowledge::resources::counter_capture::CounterRead::Waits,
        )),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Pool)])
    .on_editions(&[crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(culprit_mssql_knowledge::resources::counter_capture::wait_budget),
    Registration::new(
        "mssql.wait-counters",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::WaitCounters))),
        Constructor::Frozen(MssqlFrozenKind::Counters(
            culprit_mssql_knowledge::resources::counter_capture::CounterRead::Waits,
        )),
    )
    .on_editions(&[crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(culprit_mssql_knowledge::resources::counter_capture::wait_budget)
    .baseline()
    .version(3),
    Registration::new(
        "mssql.instance-wait-counters",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::WaitCounters))),
        Constructor::Frozen(MssqlFrozenKind::Counters(
            culprit_mssql_knowledge::resources::counter_capture::CounterRead::Waits,
        )),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(crate::instance::SUPPORTED_EDITIONS)
    .bounded(culprit_mssql_knowledge::resources::counter_capture::wait_budget)
    .baseline()
    .version(2),
    Registration::new(
        read_sources::replication::REPLICATION_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Replication)),
        Constructor::Frozen(MssqlFrozenKind::Replication),
    )
    .bounded(replication::bounded_budget)
    .baseline()
    .version(read_sources::replication::REPLICATION_RECIPE.version),
    Registration::new(
        "mssql.settings",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Settings)),
        Constructor::Frozen(MssqlFrozenKind::Settings),
    )
    .bounded(culprit_mssql_knowledge::catalog::settings::bounded_budget)
    .baseline()
    .version(8),
    Registration::new(
        "mssql.resource-pool-settings",
        culprit_core::facts::mssql::resource_pool_settings_selector(),
        Constructor::Frozen(MssqlFrozenKind::PoolSettings),
    )
    .shared(&[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Pool)])
    .on_editions(&[5])
    .bounded(culprit_mssql_knowledge::resources::pool::settings::bounded_budget),
    Registration::cache(read_sources::activity::STATEMENT_GRANTS_RECIPE.id, CacheRead::StatementGrants)
        .version(read_sources::activity::STATEMENT_GRANTS_RECIPE.version),
    Registration::catalog("mssql.index-operations", CatalogRead::IndexOperations)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .bounded(streamed::catalog_budget)
        .version(3),
    Registration::catalog(read_sources::catalog::TABLES_RECIPE.id, CatalogRead::Tables)
        .baseline()
        .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
        .bounded(streamed::catalog_budget)
        .version(read_sources::catalog::TABLES_RECIPE.version),
    Registration::catalog(read_sources::catalog::FOREIGN_KEYS_RECIPE.id, CatalogRead::ForeignKeys)
        .baseline()
        .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
        .bounded(streamed::catalog_budget)
        .version(read_sources::catalog::FOREIGN_KEYS_RECIPE.version),
    Registration::catalog(read_sources::catalog::COLUMNS_RECIPE.id, CatalogRead::Columns)
        .baseline()
        .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
        .bounded(streamed::catalog_budget)
        .version(read_sources::catalog::COLUMNS_RECIPE.version),
    Registration::catalog(read_sources::catalog::STATISTICS_RECIPE.id, CatalogRead::Statistics)
        .baseline()
        .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
        .bounded(streamed::catalog_budget)
        .version(read_sources::catalog::STATISTICS_RECIPE.version),
    Registration::catalog(read_sources::catalog::INDEXES_RECIPE.id, CatalogRead::Indexes)
        .baseline()
        .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
        .bounded(streamed::catalog_budget)
        .version(read_sources::catalog::INDEXES_RECIPE.version),
    Registration::catalog(read_sources::catalog::CHECK_CONSTRAINTS_RECIPE.id, CatalogRead::CheckConstraints)
        .baseline()
        .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
        .bounded(streamed::catalog_budget)
        .version(read_sources::catalog::CHECK_CONSTRAINTS_RECIPE.version),
    Registration::logical(read_sources::query_store::QUERY_COMPILATION_RECIPE.id, crate::LogicalRead::QueryCompilation)
        .bounded(compilation::bounded_budget)
        .version(read_sources::query_store::QUERY_COMPILATION_RECIPE.version),
    Registration::cache(read_sources::query_store::CACHED_RUNTIME_RECIPE.id, CacheRead::Runtime)
        .version(read_sources::query_store::CACHED_RUNTIME_RECIPE.version),
    Registration::catalog(read_sources::catalog::OBJECTS_RECIPE.id, CatalogRead::Objects)
        .baseline()
        .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
        .bounded(streamed::catalog_budget)
        .version(read_sources::catalog::OBJECTS_RECIPE.version),
    Registration::catalog(read_sources::catalog::TRIGGERS_RECIPE.id, CatalogRead::Triggers)
        .baseline()
        .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
        .bounded(streamed::catalog_budget)
        .version(read_sources::catalog::TRIGGERS_RECIPE.version),
    Registration::catalog(read_sources::catalog::PARTITIONS_RECIPE.id, CatalogRead::Partitions)
        .baseline()
        .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
        .bounded(streamed::catalog_budget)
        .version(read_sources::catalog::PARTITIONS_RECIPE.version),
    Registration::cache(read_sources::query_store::CACHED_DEFINITIONS_RECIPE.id, CacheRead::Definitions)
        .version(read_sources::query_store::CACHED_DEFINITIONS_RECIPE.version),
    Registration::cache(read_sources::query_store::RETAINED_PLANS_RECIPE.id, CacheRead::RetainedPlans)
        .version(read_sources::query_store::RETAINED_PLANS_RECIPE.version)
        .bounded(retained_definitions::bounded_budget),
];

pub(super) fn declarations() -> Vec<RecipeDescriptor> {
    REGISTRATIONS.iter().map(Registration::descriptor).collect()
}

/// Discovery has already observed the native platform. Derive its routes from the same registrations without
/// equating this platform filter with live permissions, retained evidence or production work qualification.
pub fn collections_for(resource: &SharedResourceIdentity, edition: i64) -> Vec<TelemetryCollection> {
    let subject = CollectionSubject::Shared { resource: resource.clone() };
    let mut collections = Vec::new();
    for registration in REGISTRATIONS {
        if registration.subjects.iter().any(|kind| kind.accepts(&subject))
            && (registration.editions.is_empty() || registration.editions.contains(&edition))
        {
            let Some(collection) = registration.selector.discoverable_collection() else { continue };
            if !collections.contains(&collection) {
                collections.push(collection);
            }
        }
    }
    collections
}

pub fn deadlock_selection(request: &CollectionRequest, profiled: bool) -> Result<DeadlockSelection> {
    request.validate()?;
    let CollectionSelection::DeadlockHistory { from, until } = &request.selection else {
        return Err(crate::read::invalid_data());
    };
    DeadlockSelection::new(&request.subject, from, until, &request.budget, profiled)
}

pub(super) fn managed_instance_selection(request: &CollectionRequest) -> Result<ManagedInstanceSelection> {
    if request.collection() != TelemetryCollection::ResourceHistory {
        return Err(crate::read::invalid_data());
    }
    ManagedInstanceSelection::new(&request.subject, request.bounds()?, &request.budget)
}

pub(super) fn resource_history_selection(request: &CollectionRequest) -> Result<ResourceHistorySelection> {
    if request.collection() != TelemetryCollection::ResourceHistory {
        return Err(crate::read::invalid_data());
    }
    ResourceHistorySelection::new(request.subject.clone(), request.bounds()?, request.budget.clone())
}

pub(super) fn history_selection(request: &CollectionRequest) -> Result<HistorySelection> {
    let CollectionSelection::QueryHistory { from, until } = &request.selection else {
        return Err(crate::read::invalid_data());
    };
    HistorySelection::new(from, until, request.budget.clone())
}

pub fn plan_collection(request: &CollectionRequest) -> Result<MssqlCollectionPlan> {
    request.validate()?;
    let recipe = REGISTRATIONS.iter().find(|recipe| recipe.accepts(request)).ok_or_else(|| {
        culprit_model::Error::new(culprit_model::ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
    })?;
    let bounded = recipe.bounded_request(request);
    bounded.budget.validate()?;
    Ok(match recipe.constructor {
        Constructor::Deadlocks => MssqlCollectionPlan::Deadlocks(deadlock_selection(&bounded, false)?),
        Constructor::ManagedInstance => MssqlCollectionPlan::ManagedInstance(managed_instance_selection(&bounded)?),
        Constructor::ResourceHistory => MssqlCollectionPlan::ResourceHistory(resource_history_selection(&bounded)?),
        Constructor::QueryHistory => MssqlCollectionPlan::QueryHistory(history_selection(&bounded)?),
        Constructor::Logical(read) => MssqlCollectionPlan::Logical(read, bounded),
        Constructor::Cache(read) => MssqlCollectionPlan::Cache(read, bounded),
        Constructor::Catalog(read) => MssqlCollectionPlan::Catalog(read, bounded),
        Constructor::Frozen(kind) => MssqlCollectionPlan::Frozen(kind, bounded),
        Constructor::Registered(open) => {
            MssqlCollectionPlan::Registered(RegisteredCollection { open, request: bounded })
        }
    })
}

// Fixture providers bind the same native reader without installing a Workspace registry.
#[cfg(any(test, feature = "native-test-support"))]
pub(super) fn open(
    pool: Arc<Pool>,
    request: &CollectionRequest,
    host: String,
    port: u16,
) -> Result<Box<dyn TelemetrySource>> {
    match plan_collection(request)? {
        MssqlCollectionPlan::Deadlocks(selection) => {
            let native =
                open_deadlocks(pool, selection, host, port, None, culprit_core::facts::mssql::deadlock_record_size)?;
            Ok(Box::new(culprit_core::facts::mssql::RetainedHistorySource::deadlocks(
                native,
                request,
                culprit_core::facts::mssql::bind_reader_work,
            )))
        }
        MssqlCollectionPlan::ManagedInstance(selection) => {
            let native = open_managed_instance(pool, selection)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_managed_instance_capture(
                native,
                request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::ResourceHistory(selection) => {
            let native = open_resource_history(pool, selection, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::RetainedHistorySource::resources(
                native,
                request,
                culprit_core::facts::mssql::bind_reader_work,
            )))
        }
        MssqlCollectionPlan::QueryHistory(selection) => {
            let reader = open_query_history(pool, selection, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::QueryStoreSource::new(
                reader,
                culprit_core::facts::mssql::bind_reader_work,
            )))
        }
        MssqlCollectionPlan::Logical(read, request) => {
            let (binding, focus) = culprit_core::facts::mssql::LogicalBinding::admit(
                &request,
                read,
                culprit_core::facts::mssql::bind_reader_work,
            )?;
            let native = open_logical(pool, read, &request.budget, focus, None, host, port)?;
            Ok(Box::new(binding.bind(native, &request)?))
        }
        MssqlCollectionPlan::Cache(read, request) => {
            let (binding, focus) = culprit_core::facts::mssql::CacheBinding::admit(
                &request,
                read,
                culprit_core::facts::mssql::bind_reader_work,
            )?;
            let native = open_cache(pool, read, &request.budget, focus, None, host, port)?;
            Ok(Box::new(binding.bind(native, &request)?))
        }
        MssqlCollectionPlan::Catalog(read, request) => {
            let native = open_catalog(pool, read, &request.budget, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_catalog_capture(
                native,
                &request,
                read,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::Counters(point), request) => {
            let native = counter_capture::open(pool, point, &request.subject, &request.budget, host, port, None)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_counter_capture(
                native,
                point,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::Processor(point), request) => {
            let native = processor_capture::open(pool, point, &request.subject, &request.budget)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_processor_capture(
                native,
                point,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::LocalPoint(point), request) => {
            let native = local_point::open(pool, point, &request.budget, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_local_point(
                native,
                point,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::Settings, request) => {
            let native = settings::open(pool, &request.budget, host, port, None)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_settings_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::PoolSettings, request) => {
            let native = pool_settings::open(pool, &request.subject, &request.budget, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_pool_settings_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::MissingIndexes, request) => {
            let native = missing_indexes::open(pool, &request.budget, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_missing_index_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::ColumnstoreRowgroups, request) => {
            let target = culprit_core::facts::mssql::columnstore_target(&request)?.clone();
            let native = columnstore_rowgroups::open(pool, target, &request.budget, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_columnstore_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::FullTextPopulations, request) => {
            let target = culprit_core::facts::mssql::full_text_target(&request)?.clone();
            let native = full_text_populations::open(pool, target, &request.budget, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_full_text_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::TableMemory, request) => {
            let target = culprit_core::facts::mssql::table_memory_target(&request)?.clone();
            let native = table_memory::open(pool, target, &request.budget, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_table_memory_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::CacheEntryMemory, request) => {
            let focus = culprit_core::facts::mssql::cache_entry_focus(&request)?.clone();
            let native = cache_entry_memory::open(pool, focus, &request.budget, host, port, None)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_cache_entry_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::QueryPlan(point), request) => {
            let native = query_plan::open(pool, point, &request.budget, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_query_plan_capture(
                native,
                point,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::ChangeCapture(family), request) => {
            let native = open_change_capture(pool, family, &request.budget, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_change_capture(
                native,
                &request,
                family,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::Replication, request) => {
            let native = open_replication(pool, &request.budget, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_replication_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::ExtendedEvents, request) => {
            let native = crate::native_failures::open(pool, &request.subject, &request.budget, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_extended_events_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::BackupHistory, request) => {
            let native = backup_history::open(pool, &request.budget, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_backup_history_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::AgentJobs, request) => {
            culprit_core::facts::mssql::require_agent_selection(&request)?;
            let native = crate::jobs::open(pool, &request.subject, &request.budget, host, port)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_agent_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::PageWriters, request) => {
            use culprit_core::facts::mssql::{bind_writer_capture, writer_request, writer_wire_size};
            let lookup = writer_request(&request)?;
            let reader = super::page_writers::open(pool, lookup, &request.budget, writer_wire_size, host, port, None)?;
            Ok(Box::new(bind_writer_capture(reader, &request, culprit_core::facts::mssql::bind_reader_work)?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::PageHolders, request) => {
            use culprit_core::facts::mssql::{bind_holder_capture, holder_request, holder_wire_size};
            let lookup = holder_request(&request)?;
            let reader = super::page_holders::open(pool, lookup, &request.budget, holder_wire_size, host, port, None)?;
            Ok(Box::new(bind_holder_capture(reader, &request, culprit_core::facts::mssql::bind_reader_work)?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::PagePopulation, request) => {
            let population = culprit_core::facts::mssql::page_population_request(&request)?;
            let native = page_population::open(pool, population, &request.budget, host, port, None)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_page_population_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::Cleanup, request) => {
            culprit_core::facts::mssql::require_cleanup_selection(&request)?;
            let reader = cleanup::open(pool, &request.budget, host, port, None)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_cleanup_capture(
                reader,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::TaskSpace, request) => {
            let scope = culprit_core::facts::mssql::task_space_request(&request)?;
            let native = task_space::open(pool, scope, &request.budget, host, port, None)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_task_space_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::WorkerStarvation, request) => {
            let expected = culprit_core::facts::mssql::worker_request(&request)?;
            let reader = worker_starvation::open(pool, expected, &request.budget, host, port, None)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_worker_capture(
                reader,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::ReadableSecondaryRecovery, request) => {
            use culprit_core::facts::mssql::{bind_reader_work, bind_recovery_capture, recovery_request};
            let selection = recovery_request(&request)?;
            let reader = readable_secondary_recovery::open(pool, selection, &request.budget, host, port, None)?;
            Ok(Box::new(bind_recovery_capture(reader, &request, bind_reader_work)?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::CurrentExecutionProfile, request) => {
            use culprit_core::facts::mssql::{bind_execution_capture, execution_profile_request};
            let focus = execution_profile_request(&request)?;
            let reader = current_execution_profile::open(pool, focus, &request.budget, host, port, None)?;
            Ok(Box::new(bind_execution_capture(reader, &request, culprit_core::facts::mssql::bind_reader_work)?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::CurrentRequestWork, request) => {
            use culprit_core::facts::mssql::{bind_current_work_capture, current_work_request};
            let origin = current_work_request(&request)?;
            let reader = current_request_work::open(pool, origin, &request.budget, host, port, None)?;
            Ok(Box::new(bind_current_work_capture(reader, &request, culprit_core::facts::mssql::bind_reader_work)?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::CompilerAdmission, request) => {
            let lookup = culprit_core::facts::mssql::compiler_request(&request)?;
            let reader = compiler_admission::open(pool, lookup, &request.budget, host, port, None)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_compiler_capture(
                reader,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::RequestMemory, request) => {
            let lookup = culprit_core::facts::mssql::grant_request(&request)?;
            let reader = request_memory::open(pool, lookup, &request.budget, host, port, None)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_grant_capture(
                reader,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::Census, request) => {
            let native = activity::open(pool, &request.subject, &request.budget, host, port, None)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_census_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Frozen(MssqlFrozenKind::Blocking, request) => {
            let lookup = culprit_core::facts::mssql::blocking_request(&request)?;
            let native = blocking::open(pool, lookup, &request.budget, host, port, None)?;
            Ok(Box::new(culprit_core::facts::mssql::bind_blocking_capture(
                native,
                &request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        MssqlCollectionPlan::Registered(read) => read.open(pool, host, port),
    }
}

#[cfg(test)]
mod tests;
