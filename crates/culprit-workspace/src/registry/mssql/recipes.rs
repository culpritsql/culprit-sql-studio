//! The installed SQL Server catalog owns selection, declarations and advertising for each native reader.
mod profiles;
use super::builtin_safety;
use culprit_core::telemetry::*;
use culprit_model::{Result, SharedResourceIdentity, SharedResourceKind};
use culprit_mssql::focused_recipe::MssqlFocusedRecipeKind;
use culprit_mssql::read_sources;
use culprit_mssql::{catalog::capture::CatalogRead, plan_capture::cache::CacheRead};
use culprit_mssql_provider::{
    DeadlockSelection, HistorySelection, LogicalRead, ManagedInstanceSelection, QueryPlanPoint,
    ResourceHistorySelection, capture_budgets as budgets,
};
#[cfg(any(feature = "collector", test))]
pub(crate) use profiles::profile_selectors;
pub(super) use profiles::profile_source;
#[derive(Clone, Copy)]
enum Constructor {
    QueryHistory,
    ResourceHistory,
    ManagedInstance,
    Deadlocks,
    Logical(LogicalRead),
    Cache(CacheRead),
    Catalog(CatalogRead),
    Frozen(MssqlFrozenKind),
}

/// The registry has checked the subject, selection and budget before either reader can be constructed.
pub(super) enum MssqlCollectionPlan {
    QueryHistory(HistorySelection),
    ResourceHistory(ResourceHistorySelection),
    ManagedInstance(ManagedInstanceSelection),
    Deadlocks(DeadlockSelection),
    Logical(LogicalRead, CollectionRequest),
    Cache(CacheRead, CollectionRequest),
    Catalog(CatalogRead, CollectionRequest),
    Frozen(MssqlFrozenKind, CollectionRequest),
}

#[derive(Clone, Copy)]
pub(super) enum MssqlFrozenKind {
    Operational,
    Counters(culprit_mssql::resources::counter_capture::CounterRead),
    Processor(culprit_mssql::resources::processor_capture::ProcessorRead),
    LocalPoint(culprit_mssql::local_point::LocalPoint),
    Settings,
    ColumnstoreRowgroups,
    FullTextPopulations,
    TableMemory,
    PoolSettings,
    MissingIndexes,
    CacheEntryMemory,
    QueryPlan(QueryPlanPoint),
    Cleanup,
    BackupHistory,
    ExtendedEvents,
    ChangeCapture(culprit_mssql::operations::change_capture::MssqlChangeCaptureFamily),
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
    const fn query_plan(id: &'static str, point: QueryPlanPoint) -> Self {
        Self::new(
            id,
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(point.dataset()))),
            Constructor::Frozen(MssqlFrozenKind::QueryPlan(point)),
        )
    }
    const fn logical(id: &'static str, read: LogicalRead) -> Self {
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
            admission: builtin_safety::policy(self.id, self.version, self.selector.clone(), &budget)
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
            CollectionSubject::Shared { resource } => resource.engine == culprit_mssql::ID,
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

const SUSPECT_RECIPE: culprit_mssql::declared_read::CaptureRecipe<culprit_mssql::suspect_pages::SuspectPages> =
    culprit_mssql::suspect_pages::READ.recipe;
const SUSPECT_EDITIONS: &[i64] = &{
    let mut editions = [0; SUSPECT_RECIPE.editions.len()];
    let mut index = 0;
    while index < editions.len() {
        editions[index] = SUSPECT_RECIPE.editions[index] as i64;
        index += 1;
    }
    editions
};
const REGISTRATIONS: &[Registration] = &[
    Registration::new(
        read_sources::replication::READABLE_SECONDARY_RECOVERY_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::ReadableSecondaryRecovery)),
        Constructor::Frozen(MssqlFrozenKind::ReadableSecondaryRecovery),
    )
    .on_editions(&[3])
    .bounded(budgets::readable_secondary_recovery)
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
    .bounded(budgets::current_execution_profile),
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
    .bounded(budgets::worker_starvation),
    Registration::new(
        "mssql.database-performance-counters",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::DatabasePerformanceCounters,
        ))),
        Constructor::Frozen(MssqlFrozenKind::LocalPoint(
            culprit_mssql::local_point::LocalPoint::DatabasePerformanceCounters,
        )),
    )
    .on_editions(&[2, 3, 4])
    .bounded(budgets::local_point)
    .version(3),
    Registration::new(
        SUSPECT_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::SuspectPages))),
        Constructor::Frozen(MssqlFrozenKind::LocalPoint(culprit_mssql::local_point::LocalPoint::SuspectPages)),
    )
    .on_editions(SUSPECT_EDITIONS)
    .bounded(budgets::suspect_pages)
    .version(SUSPECT_RECIPE.version),
    Registration::new(
        "mssql.agent-jobs",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Jobs)),
        Constructor::Frozen(MssqlFrozenKind::AgentJobs),
    )
    .shared(&[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)])
    .bounded(budgets::agent_jobs)
    .version(2),
    Registration::logical("mssql.hyperscale-log-components", LogicalRead::HyperscaleLogComponents)
        .bounded(budgets::hyperscale_log_components)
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
    .on_editions(&[culprit_mssql::platform::ENGINE_EDITION_MANAGED_INSTANCE])
    .bounded(culprit_mssql::resources::managed_instance::bounded_budget)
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
    .bounded(budgets::database_deadlocks)
    .baseline()
    .version(3),
    Registration::new(
        "mssql.system-health-deadlocks",
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory),
        Constructor::Deadlocks,
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(culprit_mssql::platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(budgets::shared_deadlocks)
    .baseline()
    .version(3),
    Registration::new(
        read_sources::activity::ACTIVITY_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Activity),
        Constructor::Frozen(MssqlFrozenKind::Census),
    )
    .bounded(budgets::activity)
    .baseline()
    .version(read_sources::activity::ACTIVITY_RECIPE.version),
    Registration::new(
        read_sources::activity::INSTANCE_ACTIVITY_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Activity),
        Constructor::Frozen(MssqlFrozenKind::Census),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(culprit_mssql::platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(budgets::activity)
    .baseline()
    .version(read_sources::activity::INSTANCE_ACTIVITY_RECIPE.version),
    Registration::new(
        read_sources::activity::BLOCKING_RECIPE.id,
        RecipeSelector::Focused(FocusedRecipeKind::Blocking),
        Constructor::Frozen(MssqlFrozenKind::Blocking),
    )
    .on_editions(&[3])
    .bounded(budgets::blocking)
    .version(read_sources::activity::BLOCKING_RECIPE.version),
    Registration::new(
        read_sources::activity::PAGE_WAIT_TARGETS_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::PageWaitTargets,
        ))),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    )
    .bounded(budgets::page_waits)
    .version(read_sources::activity::PAGE_WAIT_TARGETS_RECIPE.version),
    Registration::new(
        read_sources::activity::PAGE_WAIT_TASKS_RECIPE.id,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitTasks)),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    )
    .bounded(budgets::page_waits)
    .version(read_sources::activity::PAGE_WAIT_TASKS_RECIPE.version),
    Registration::new(
        read_sources::activity::SHARED_TEMPDB_PAGE_WAIT_TARGETS_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::PageWaitTargets,
        ))),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .bounded(budgets::page_waits)
    .version(read_sources::activity::SHARED_TEMPDB_PAGE_WAIT_TARGETS_RECIPE.version),
    Registration::new(
        "mssql.focused-page-wait",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait)),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    )
    .bounded(budgets::focused_page_waits)
    .version(4),
    Registration::new(
        "mssql.focused-page-task-holders",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageTaskHolders)),
        Constructor::Frozen(MssqlFrozenKind::PageHolders),
    )
    .bounded(budgets::page_holders)
    .version(4),
    Registration::new(
        "mssql.focused-page-wait-writers",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitWriters)),
        Constructor::Frozen(MssqlFrozenKind::PageWriters),
    )
    .bounded(budgets::page_writers)
    .version(5),
    Registration::new(
        "mssql.focused-shared-tempdb-page-wait",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait)),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .bounded(budgets::focused_page_waits)
    .version(5),
    Registration::new(
        "mssql.focused-compiler-admission",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CompilationAdmission)),
        Constructor::Frozen(MssqlFrozenKind::CompilerAdmission),
    )
    .bounded(budgets::compiler_admission)
    .version(4),
    Registration::new(
        "mssql.focused-shared-compiler-admission",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CompilationAdmission)),
        Constructor::Frozen(MssqlFrozenKind::CompilerAdmission),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .bounded(budgets::compiler_admission)
    .version(4),
    Registration::new(
        "mssql.current-request-memory",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::CurrentRequestMemory,
        ))),
        Constructor::Frozen(MssqlFrozenKind::RequestMemory),
    )
    .bounded(budgets::request_memory)
    .version(7),
    Registration::new(
        "mssql.current-request-work",
        RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
        Constructor::Frozen(MssqlFrozenKind::CurrentRequestWork),
    )
    .bounded(budgets::current_request_work)
    .version(2),
    Registration::new(
        "mssql.focused-request-memory",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::RequestMemory)),
        Constructor::Frozen(MssqlFrozenKind::RequestMemory),
    )
    .bounded(budgets::request_memory)
    .version(7),
    Registration::new(
        "mssql.cache-entry-memory",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CacheEntryMemory)),
        Constructor::Frozen(MssqlFrozenKind::CacheEntryMemory),
    )
    .bounded(budgets::cache_entry_memory)
    .version(3),
    Registration::new(
        "mssql.task-space",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::TaskSpace))),
        Constructor::Frozen(MssqlFrozenKind::TaskSpace),
    )
    .bounded(budgets::task_space)
    .version(6),
    Registration::new(
        "mssql.cleanup",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Cleanup)),
        Constructor::Frozen(MssqlFrozenKind::Cleanup),
    )
    .bounded(budgets::cleanup)
    .on_editions(&[2, 3, 4, 5, 8])
    .baseline()
    .version(5),
    Registration::new(
        "mssql.table-memory",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::TableMemory)),
        Constructor::Frozen(MssqlFrozenKind::TableMemory),
    )
    .bounded(budgets::table_memory)
    .version(2),
    Registration::new(
        "mssql.columnstore-rowgroups",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::ColumnstoreRowgroups)),
        Constructor::Frozen(MssqlFrozenKind::ColumnstoreRowgroups),
    )
    .bounded(budgets::columnstore_rowgroups)
    .version(3),
    Registration::new(
        "mssql.full-text-populations",
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::FullTextPopulations)),
        Constructor::Frozen(MssqlFrozenKind::FullTextPopulations),
    )
    .bounded(budgets::full_text_populations)
    .version(2),
    Registration::new(
        "mssql.cdc",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::Cdc))),
        Constructor::Frozen(MssqlFrozenKind::ChangeCapture(
            culprit_mssql::operations::change_capture::MssqlChangeCaptureFamily::Cdc,
        )),
    )
    .bounded(budgets::change_capture)
    .version(3),
    Registration::new(
        "mssql.change-feed",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::ChangeFeed))),
        Constructor::Frozen(MssqlFrozenKind::ChangeCapture(
            culprit_mssql::operations::change_capture::MssqlChangeCaptureFamily::ChangeFeed,
        )),
    )
    .bounded(budgets::change_capture)
    .version(2),
    Registration::new(
        "mssql.backup-history",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::BackupHistory))),
        Constructor::Frozen(MssqlFrozenKind::BackupHistory),
    )
    .bounded(budgets::backup_history)
    .on_editions(&[2, 3, 4, 5, 8])
    .version(3),
    Registration::new(
        "mssql.operational",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        Constructor::Frozen(MssqlFrozenKind::Operational),
    )
    .bounded(budgets::operational)
    .baseline()
    .on_editions(&[2, 3, 4, 5, 8])
    .version(13),
    Registration::new(
        "mssql.process-cpu",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::ProcessCpu))),
        Constructor::Frozen(MssqlFrozenKind::Processor(
            culprit_mssql::resources::processor_capture::ProcessorRead::ProcessCpu,
        )),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(&[2, 3, 4])
    .bounded(budgets::process_cpu),
    Registration::new(
        "mssql.numa-nodes",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::NumaNodes))),
        Constructor::Frozen(MssqlFrozenKind::Processor(
            culprit_mssql::resources::processor_capture::ProcessorRead::NumaNodes,
        )),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(culprit_mssql::platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(budgets::numa_nodes),
    Registration::new(
        "mssql.pool-operational",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        Constructor::Frozen(MssqlFrozenKind::Operational),
    )
    .baseline()
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Pool)])
    .on_editions(&[culprit_mssql::platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(budgets::pool_operational)
    .version(2),
    Registration::new(
        "mssql.shared-operational",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        Constructor::Frozen(MssqlFrozenKind::Operational),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .bounded(budgets::operational)
    .baseline()
    .version(13),
    Registration::new(
        "mssql.memory-failures",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::MemoryFailures))),
        Constructor::Frozen(MssqlFrozenKind::Counters(
            culprit_mssql::resources::counter_capture::CounterRead::MemoryFailures,
        )),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance), RecipeSubject::Shared(SharedResourceKind::Pool)])
    .bounded(budgets::memory_failure)
    .on_editions(&[
        culprit_mssql::platform::ENGINE_EDITION_AZURE_SQL_DATABASE,
        culprit_mssql::platform::ENGINE_EDITION_MANAGED_INSTANCE,
    ])
    .baseline()
    .version(3),
    Registration::new(
        "mssql.native-failures",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures)),
        Constructor::Frozen(MssqlFrozenKind::ExtendedEvents),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(culprit_mssql::platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(budgets::extended_events),
    Registration::new(
        "mssql.database-native-failures",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures)),
        Constructor::Frozen(MssqlFrozenKind::ExtendedEvents),
    )
    .on_editions(&[culprit_mssql::platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(budgets::extended_events),
    Registration::query_plan(read_sources::query_store::PLAN_CACHE_SUMMARY_RECIPE.id, QueryPlanPoint::CacheSummary)
        .baseline()
        .version(read_sources::query_store::PLAN_CACHE_SUMMARY_RECIPE.version),
    Registration::new(
        read_sources::catalog::MISSING_INDEXES_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::MissingIndexes))),
        Constructor::Frozen(MssqlFrozenKind::MissingIndexes),
    )
    .baseline()
    .on_editions(culprit_mssql::catalog::EDITIONS)
    .bounded(budgets::catalog)
    .version(read_sources::catalog::MISSING_INDEXES_RECIPE.version),
    Registration::query_plan("mssql.tuning", QueryPlanPoint::Tuning).bounded(budgets::query_tuning).version(4),
    Registration::new(
        "mssql.pool-wait-counters",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::WaitCounters))),
        Constructor::Frozen(MssqlFrozenKind::Counters(culprit_mssql::resources::counter_capture::CounterRead::Waits)),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Pool)])
    .on_editions(&[culprit_mssql::platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(budgets::pool_current),
    Registration::new(
        "mssql.wait-counters",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::WaitCounters))),
        Constructor::Frozen(MssqlFrozenKind::Counters(culprit_mssql::resources::counter_capture::CounterRead::Waits)),
    )
    .on_editions(&[culprit_mssql::platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(budgets::wait_counter)
    .baseline()
    .version(3),
    Registration::new(
        "mssql.instance-wait-counters",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::WaitCounters))),
        Constructor::Frozen(MssqlFrozenKind::Counters(culprit_mssql::resources::counter_capture::CounterRead::Waits)),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(culprit_mssql::platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(budgets::wait_counter)
    .baseline()
    .version(2),
    Registration::new(
        read_sources::replication::REPLICATION_RECIPE.id,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Replication)),
        Constructor::Frozen(MssqlFrozenKind::Replication),
    )
    .bounded(budgets::replication)
    .baseline()
    .version(read_sources::replication::REPLICATION_RECIPE.version),
    Registration::new(
        "mssql.settings",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Settings)),
        Constructor::Frozen(MssqlFrozenKind::Settings),
    )
    .bounded(culprit_mssql::catalog::settings::bounded_budget)
    .baseline()
    .version(8),
    Registration::new(
        "mssql.resource-pool-settings",
        culprit_core::facts::mssql::resource_pool_settings_selector(),
        Constructor::Frozen(MssqlFrozenKind::PoolSettings),
    )
    .shared(&[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Pool)])
    .on_editions(&[5])
    .bounded(culprit_mssql::resources::pool::settings::bounded_budget),
    Registration::cache(read_sources::activity::STATEMENT_GRANTS_RECIPE.id, CacheRead::StatementGrants)
        .version(read_sources::activity::STATEMENT_GRANTS_RECIPE.version),
    Registration::catalog("mssql.index-operations", CatalogRead::IndexOperations)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .bounded(budgets::catalog)
        .version(3),
    Registration::catalog(read_sources::catalog::TABLES_RECIPE.id, CatalogRead::Tables)
        .baseline()
        .on_editions(culprit_mssql::catalog::EDITIONS)
        .bounded(budgets::catalog)
        .version(read_sources::catalog::TABLES_RECIPE.version),
    Registration::catalog(read_sources::catalog::FOREIGN_KEYS_RECIPE.id, CatalogRead::ForeignKeys)
        .baseline()
        .on_editions(culprit_mssql::catalog::EDITIONS)
        .bounded(budgets::catalog)
        .version(read_sources::catalog::FOREIGN_KEYS_RECIPE.version),
    Registration::catalog(read_sources::catalog::COLUMNS_RECIPE.id, CatalogRead::Columns)
        .baseline()
        .on_editions(culprit_mssql::catalog::EDITIONS)
        .bounded(budgets::catalog)
        .version(read_sources::catalog::COLUMNS_RECIPE.version),
    Registration::catalog(read_sources::catalog::STATISTICS_RECIPE.id, CatalogRead::Statistics)
        .baseline()
        .on_editions(culprit_mssql::catalog::EDITIONS)
        .bounded(budgets::catalog)
        .version(read_sources::catalog::STATISTICS_RECIPE.version),
    Registration::catalog(read_sources::catalog::INDEXES_RECIPE.id, CatalogRead::Indexes)
        .baseline()
        .on_editions(culprit_mssql::catalog::EDITIONS)
        .bounded(budgets::catalog)
        .version(read_sources::catalog::INDEXES_RECIPE.version),
    Registration::catalog(read_sources::catalog::CHECK_CONSTRAINTS_RECIPE.id, CatalogRead::CheckConstraints)
        .baseline()
        .on_editions(culprit_mssql::catalog::EDITIONS)
        .bounded(budgets::catalog)
        .version(read_sources::catalog::CHECK_CONSTRAINTS_RECIPE.version),
    Registration::logical(read_sources::query_store::QUERY_COMPILATION_RECIPE.id, LogicalRead::QueryCompilation)
        .bounded(budgets::compilation)
        .version(read_sources::query_store::QUERY_COMPILATION_RECIPE.version),
    Registration::cache(read_sources::query_store::CACHED_RUNTIME_RECIPE.id, CacheRead::Runtime)
        .version(read_sources::query_store::CACHED_RUNTIME_RECIPE.version),
    Registration::catalog(read_sources::catalog::OBJECTS_RECIPE.id, CatalogRead::Objects)
        .baseline()
        .on_editions(culprit_mssql::catalog::EDITIONS)
        .bounded(budgets::catalog)
        .version(read_sources::catalog::OBJECTS_RECIPE.version),
    Registration::catalog(read_sources::catalog::TRIGGERS_RECIPE.id, CatalogRead::Triggers)
        .baseline()
        .on_editions(culprit_mssql::catalog::EDITIONS)
        .bounded(budgets::catalog)
        .version(read_sources::catalog::TRIGGERS_RECIPE.version),
    Registration::catalog(read_sources::catalog::PARTITIONS_RECIPE.id, CatalogRead::Partitions)
        .baseline()
        .on_editions(culprit_mssql::catalog::EDITIONS)
        .bounded(budgets::catalog)
        .version(read_sources::catalog::PARTITIONS_RECIPE.version),
    Registration::cache(read_sources::query_store::CACHED_DEFINITIONS_RECIPE.id, CacheRead::Definitions)
        .version(read_sources::query_store::CACHED_DEFINITIONS_RECIPE.version),
    Registration::cache(read_sources::query_store::RETAINED_PLANS_RECIPE.id, CacheRead::RetainedPlans)
        .version(read_sources::query_store::RETAINED_PLANS_RECIPE.version)
        .bounded(budgets::retained_definitions),
];

pub(crate) fn declarations() -> Vec<RecipeDescriptor> {
    REGISTRATIONS.iter().map(Registration::descriptor).collect()
}

/// Discovery has already observed the native platform. Derive its routes from the same registrations without
/// equating this platform filter with live permissions, retained evidence or production work qualification.
pub(super) fn collections_for(resource: &SharedResourceIdentity, edition: i64) -> Vec<TelemetryCollection> {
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

pub(super) fn deadlock_selection(request: &CollectionRequest, profiled: bool) -> Result<DeadlockSelection> {
    request.validate()?;
    let CollectionSelection::DeadlockHistory { from, until } = &request.selection else {
        return Err(culprit_mssql::row::invalid_data());
    };
    DeadlockSelection::new(&request.subject, from, until, &request.budget, profiled)
}

pub(super) fn managed_instance_selection(request: &CollectionRequest) -> Result<ManagedInstanceSelection> {
    if request.collection() != TelemetryCollection::ResourceHistory {
        return Err(culprit_mssql::row::invalid_data());
    }
    ManagedInstanceSelection::new(&request.subject, request.bounds()?, &request.budget)
}

pub(super) fn resource_history_selection(request: &CollectionRequest) -> Result<ResourceHistorySelection> {
    if request.collection() != TelemetryCollection::ResourceHistory {
        return Err(culprit_mssql::row::invalid_data());
    }
    ResourceHistorySelection::new(request.subject.clone(), request.bounds()?, request.budget.clone())
}

pub(super) fn history_selection(request: &CollectionRequest) -> Result<HistorySelection> {
    let CollectionSelection::QueryHistory { from, until } = &request.selection else {
        return Err(culprit_mssql::row::invalid_data());
    };
    HistorySelection::new(from, until, request.budget.clone())
}

pub(super) fn plan_collection(request: &CollectionRequest) -> Result<MssqlCollectionPlan> {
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
    })
}

#[cfg(test)]
mod tests;
