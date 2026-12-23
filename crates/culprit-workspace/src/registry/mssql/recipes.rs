//! The SQL Server catalog installs native declarations with their selectors, subjects and readers.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::{MssqlChangeCaptureFamily, MssqlDataset, MssqlFocusedRecipeKind, MssqlQuestion};
use culprit_protocol::{recipes::RecipeSubject, scan_sources::same_id};

use culprit_protocol::CollectionSubject;
use culprit_protocol::RecipePurpose;
mod profiles;
use super::builtin_safety;
use culprit_core::telemetry::*;
use culprit_model::{Result, SharedResourceIdentity, SharedResourceKind};
use culprit_mssql_provider::capture_budgets::declared_budget;
use culprit_mssql_provider::capture_recipes::{self as native, CaptureRead, DECLARED, NativeRecipe, Selects};
use culprit_mssql_provider::{
    CacheRead, CatalogRead, CounterRead, DeadlockSelection, HistorySelection, LocalPoint, LogicalRead,
    ManagedInstanceSelection, ProcessorRead, QueryPlanPoint, ResourceHistorySelection,
};
#[cfg(feature = "collector")]
pub(crate) use profiles::profile_selectors;
pub(super) use profiles::profile_source;
#[derive(Clone, Copy)]
pub(super) enum Constructor {
    Declared(&'static CaptureRead),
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
    Declared(&'static CaptureRead, CollectionRequest),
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
    Counters(CounterRead),
    Processor(ProcessorRead),
    LocalPoint(LocalPoint),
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
    ChangeCapture(MssqlChangeCaptureFamily),
    Replication,
    AgentJobs,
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

struct Registration {
    native: NativeRecipe,
    purpose: RecipePurpose,
    selector: RecipeSelector,
    subjects: &'static [RecipeSubject],
    constructor: Constructor,
}
impl Registration {
    fn declared(read: &'static CaptureRead) -> Self {
        Self {
            native: read.native(),
            purpose: read.purpose,
            selector: match read.selects {
                Selects::Focused(kind) => RecipeSelector::Focused(FocusedRecipeKind::Mssql(kind)),
            },
            subjects: read.subjects,
            constructor: Constructor::Declared(read),
        }
    }
    const fn query_plan(native: NativeRecipe, point: QueryPlanPoint) -> Self {
        Self::new(
            native,
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                point.dataset(),
            )))),
            Constructor::Frozen(MssqlFrozenKind::QueryPlan(point)),
        )
    }
    const fn logical(native: NativeRecipe, read: LogicalRead) -> Self {
        Self::new(
            native,
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                read.dataset(),
            )))),
            Constructor::Logical(read),
        )
    }
    const fn cache(native: NativeRecipe, read: CacheRead) -> Self {
        Self::new(
            native,
            RecipeSelector::Collection(TelemetryCollection::Snapshot(culprit_core::facts::mssql::cache_dataset(read))),
            Constructor::Cache(read),
        )
    }
    const fn catalog(native: NativeRecipe) -> Self {
        let Some(culprit_mssql_provider::safety::GuardedRead::Catalog(read)) = native.guard else {
            panic!("a catalog registration must use a catalog recipe");
        };
        Self::new(
            native,
            RecipeSelector::Collection(TelemetryCollection::Snapshot(culprit_core::facts::mssql::catalog_dataset(
                read,
            ))),
            Constructor::Catalog(read),
        )
    }
    const fn new(native: NativeRecipe, selector: RecipeSelector, constructor: Constructor) -> Self {
        Self {
            native,
            purpose: RecipePurpose::Investigation,
            selector,
            subjects: &[RecipeSubject::Database],
            constructor,
        }
    }
    const fn baseline(mut self) -> Self {
        self.purpose = RecipePurpose::Baseline;
        self
    }
    const fn shared(mut self, subjects: &'static [RecipeSubject]) -> Self {
        self.subjects = subjects;
        self
    }
    fn descriptor(&self) -> RecipeDescriptor {
        let budget = declared_budget(&self.native);
        RecipeDescriptor {
            id: self.native.id.into(),
            version: self.native.version,
            purpose: self.purpose,
            selector: self.selector.clone(),
            subjects: self.subjects.to_vec(),
            admission: builtin_safety::policy(&self.native, self.purpose, self.selector.clone(), &budget)
                .map(|policy| RecipeAdmission::BuiltinSafety(Box::new(policy)))
                .unwrap_or(RecipeAdmission::Unqualified),
            budget,
        }
    }
    fn accepts(&self, request: &CollectionRequest) -> bool {
        let provider_matches = match &request.subject {
            CollectionSubject::Database => true,
            CollectionSubject::ConfiguredConnection { .. } => false,
            CollectionSubject::Shared { resource } => resource.engine == culprit_mssql_portable::ID,
        };
        provider_matches
            && self.selector.matches(request)
            && self.subjects.iter().any(|subject| subject.accepts(&request.subject))
    }
    fn bounded_request(&self, request: &CollectionRequest) -> CollectionRequest {
        let mut request = request.clone();
        request.budget = request.budget.intersection(&declared_budget(&self.native));
        request
    }
}

const REGISTRATIONS: &[Registration] = &[
    Registration::new(
        native::READABLE_SECONDARY_RECOVERY,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::ReadableSecondaryRecovery)),
        Constructor::Frozen(MssqlFrozenKind::ReadableSecondaryRecovery),
    ),
    Registration::new(
        native::CURRENT_EXECUTION_PROFILE,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::CurrentExecutionProfile,
        )))),
        Constructor::Frozen(MssqlFrozenKind::CurrentExecutionProfile),
    ),
    Registration::new(
        native::WORKER_STARVATION,
        SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector(),
        Constructor::Frozen(MssqlFrozenKind::WorkerStarvation),
    )
    .shared(&[
        RecipeSubject::Database,
        RecipeSubject::Shared(SharedResourceKind::Instance),
        RecipeSubject::Shared(SharedResourceKind::Node),
    ]),
    Registration::new(
        native::DATABASE_PERFORMANCE_COUNTERS,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::DatabasePerformanceCounters,
        )))),
        Constructor::Frozen(MssqlFrozenKind::LocalPoint(LocalPoint::DatabasePerformanceCounters)),
    ),
    Registration::new(
        native::SUSPECT_PAGES,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::SuspectPages,
        )))),
        Constructor::Frozen(MssqlFrozenKind::LocalPoint(LocalPoint::SuspectPages)),
    ),
    Registration::new(
        native::AGENT_JOBS,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Jobs)),
        Constructor::Frozen(MssqlFrozenKind::AgentJobs),
    )
    .shared(&[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)]),
    Registration::logical(native::HYPERSCALE_LOG_COMPONENTS, LogicalRead::HyperscaleLogComponents),
    Registration::new(
        native::QUERY_HISTORY,
        RecipeSelector::Collection(TelemetryCollection::QueryHistory),
        Constructor::QueryHistory,
    )
    .baseline(),
    Registration::new(
        native::RESOURCE_HISTORY,
        RecipeSelector::Collection(TelemetryCollection::ResourceHistory),
        Constructor::ResourceHistory,
    )
    .baseline(),
    Registration::new(
        native::MANAGED_INSTANCE_RESOURCE_HISTORY,
        RecipeSelector::Collection(TelemetryCollection::ResourceHistory),
        Constructor::ManagedInstance,
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)]),
    Registration::new(
        native::POOL_RESOURCE_HISTORY,
        RecipeSelector::Collection(TelemetryCollection::ResourceHistory),
        Constructor::ResourceHistory,
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Pool)])
    .baseline(),
    Registration::new(
        native::DEADLOCK_HISTORY,
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory),
        Constructor::Deadlocks,
    )
    .baseline(),
    Registration::new(
        native::SYSTEM_HEALTH_DEADLOCKS,
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory),
        Constructor::Deadlocks,
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .baseline(),
    Registration::new(
        native::ACTIVITY,
        RecipeSelector::Collection(TelemetryCollection::Activity),
        Constructor::Frozen(MssqlFrozenKind::Census),
    )
    .baseline(),
    Registration::new(
        native::INSTANCE_ACTIVITY,
        RecipeSelector::Collection(TelemetryCollection::Activity),
        Constructor::Frozen(MssqlFrozenKind::Census),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .baseline(),
    Registration::new(
        native::BLOCKING,
        RecipeSelector::Focused(FocusedRecipeKind::Blocking),
        Constructor::Frozen(MssqlFrozenKind::Blocking),
    ),
    Registration::new(
        native::PAGE_WAIT_TARGETS,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::PageWaitTargets,
        )))),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    ),
    Registration::new(
        native::PAGE_WAIT_TASKS,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitTasks)),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    ),
    Registration::new(
        native::SHARED_TEMPDB_PAGE_WAIT_TARGETS,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::PageWaitTargets,
        )))),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)]),
    Registration::new(
        native::FOCUSED_PAGE_WAIT,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait)),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    ),
    Registration::new(
        native::FOCUSED_PAGE_TASK_HOLDERS,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageTaskHolders)),
        Constructor::Frozen(MssqlFrozenKind::PageHolders),
    ),
    Registration::new(
        native::FOCUSED_PAGE_WAIT_WRITERS,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitWriters)),
        Constructor::Frozen(MssqlFrozenKind::PageWriters),
    ),
    Registration::new(
        native::FOCUSED_SHARED_TEMPDB_PAGE_WAIT,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait)),
        Constructor::Frozen(MssqlFrozenKind::PagePopulation),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)]),
    Registration::new(
        native::CURRENT_REQUEST_MEMORY,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::CurrentRequestMemory,
        )))),
        Constructor::Frozen(MssqlFrozenKind::RequestMemory),
    ),
    Registration::new(
        native::CURRENT_REQUEST_WORK,
        RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
        Constructor::Frozen(MssqlFrozenKind::CurrentRequestWork),
    ),
    Registration::new(
        native::FOCUSED_REQUEST_MEMORY,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::RequestMemory)),
        Constructor::Frozen(MssqlFrozenKind::RequestMemory),
    ),
    Registration::new(
        native::CACHE_ENTRY_MEMORY,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CacheEntryMemory)),
        Constructor::Frozen(MssqlFrozenKind::CacheEntryMemory),
    ),
    Registration::new(
        native::TASK_SPACE,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::TaskSpace,
        )))),
        Constructor::Frozen(MssqlFrozenKind::TaskSpace),
    ),
    Registration::new(
        native::CLEANUP,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Cleanup)),
        Constructor::Frozen(MssqlFrozenKind::Cleanup),
    )
    .baseline(),
    Registration::new(
        native::TABLE_MEMORY,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::TableMemory)),
        Constructor::Frozen(MssqlFrozenKind::TableMemory),
    ),
    Registration::new(
        native::COLUMNSTORE_ROWGROUPS,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::ColumnstoreRowgroups)),
        Constructor::Frozen(MssqlFrozenKind::ColumnstoreRowgroups),
    ),
    Registration::new(
        native::FULL_TEXT_POPULATIONS,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::FullTextPopulations)),
        Constructor::Frozen(MssqlFrozenKind::FullTextPopulations),
    ),
    Registration::new(
        native::CDC,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::Cdc,
        )))),
        Constructor::Frozen(MssqlFrozenKind::ChangeCapture(MssqlChangeCaptureFamily::Cdc)),
    ),
    Registration::new(
        native::CHANGE_FEED,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::ChangeFeed,
        )))),
        Constructor::Frozen(MssqlFrozenKind::ChangeCapture(MssqlChangeCaptureFamily::ChangeFeed)),
    ),
    Registration::new(
        native::BACKUP_HISTORY,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::BackupHistory,
        )))),
        Constructor::Frozen(MssqlFrozenKind::BackupHistory),
    ),
    Registration::new(
        native::OPERATIONAL,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        Constructor::Frozen(MssqlFrozenKind::Operational),
    )
    .baseline(),
    Registration::new(
        native::PROCESS_CPU,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::ProcessCpu,
        )))),
        Constructor::Frozen(MssqlFrozenKind::Processor(ProcessorRead::ProcessCpu)),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)]),
    Registration::new(
        native::NUMA_NODES,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::NumaNodes,
        )))),
        Constructor::Frozen(MssqlFrozenKind::Processor(ProcessorRead::NumaNodes)),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)]),
    Registration::new(
        native::POOL_OPERATIONAL,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        Constructor::Frozen(MssqlFrozenKind::Operational),
    )
    .baseline()
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Pool)]),
    Registration::new(
        native::SHARED_OPERATIONAL,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        Constructor::Frozen(MssqlFrozenKind::Operational),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .baseline(),
    Registration::new(
        native::MEMORY_FAILURES,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::MemoryFailures,
        )))),
        Constructor::Frozen(MssqlFrozenKind::Counters(CounterRead::MemoryFailures)),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance), RecipeSubject::Shared(SharedResourceKind::Pool)])
    .baseline(),
    Registration::new(
        native::NATIVE_FAILURES,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures)),
        Constructor::Frozen(MssqlFrozenKind::ExtendedEvents),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)]),
    Registration::new(
        native::DATABASE_NATIVE_FAILURES,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures)),
        Constructor::Frozen(MssqlFrozenKind::ExtendedEvents),
    ),
    Registration::query_plan(native::PLAN_CACHE_SUMMARY, QueryPlanPoint::CacheSummary).baseline(),
    Registration::new(
        native::MISSING_INDEXES,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::MissingIndexes,
        )))),
        Constructor::Frozen(MssqlFrozenKind::MissingIndexes),
    )
    .baseline(),
    Registration::query_plan(native::TUNING, QueryPlanPoint::Tuning),
    Registration::new(
        native::POOL_WAIT_COUNTERS,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::WaitCounters,
        )))),
        Constructor::Frozen(MssqlFrozenKind::Counters(CounterRead::Waits)),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Pool)])
    .baseline(),
    Registration::new(
        native::WAIT_COUNTERS,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::WaitCounters,
        )))),
        Constructor::Frozen(MssqlFrozenKind::Counters(CounterRead::Waits)),
    )
    .baseline(),
    Registration::new(
        native::INSTANCE_WAIT_COUNTERS,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::WaitCounters,
        )))),
        Constructor::Frozen(MssqlFrozenKind::Counters(CounterRead::Waits)),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .baseline(),
    Registration::new(
        native::REPLICATION,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Replication)),
        Constructor::Frozen(MssqlFrozenKind::Replication),
    )
    .baseline(),
    Registration::new(
        native::SETTINGS,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Settings)),
        Constructor::Frozen(MssqlFrozenKind::Settings),
    )
    .baseline(),
    Registration::new(
        native::RESOURCE_POOL_SETTINGS,
        culprit_core::facts::mssql::resource_pool_settings_selector(),
        Constructor::Frozen(MssqlFrozenKind::PoolSettings),
    )
    .shared(&[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Pool)]),
    Registration::cache(native::STATEMENT_GRANTS, CacheRead::StatementGrants),
    Registration::catalog(native::INDEX_OPERATIONS).baseline(),
    Registration::catalog(native::TABLES).baseline(),
    Registration::catalog(native::FOREIGN_KEYS).baseline(),
    Registration::catalog(native::COLUMNS).baseline(),
    Registration::catalog(native::STATISTICS).baseline(),
    Registration::catalog(native::INDEXES).baseline(),
    Registration::catalog(native::CHECK_CONSTRAINTS).baseline(),
    Registration::logical(native::QUERY_COMPILATION, LogicalRead::QueryCompilation),
    Registration::cache(native::CACHED_RUNTIME, CacheRead::Runtime),
    Registration::catalog(native::OBJECTS).baseline(),
    Registration::catalog(native::TRIGGERS).baseline(),
    Registration::catalog(native::PARTITIONS).baseline(),
    Registration::cache(native::CACHED_DEFINITIONS, CacheRead::Definitions),
    Registration::cache(native::RETAINED_PLANS, CacheRead::RetainedPlans),
];

/// A row and a hand-written registration can't share an ID, so a recipe that moves to the table leaves this list.
const _: () = {
    let mut index = 0;
    while index < REGISTRATIONS.len() {
        let mut row = 0;
        while row < DECLARED.len() {
            assert!(
                !same_id(REGISTRATIONS[index].native.id, DECLARED[row].id),
                "a recipe has both a row in DECLARED and a registration of its own"
            );
            row += 1;
        }
        index += 1;
    }
};

/// Every installed recipe: the ones registered by hand, then one for each row of the table.
fn registrations() -> impl Iterator<Item = &'static Registration> {
    static ROWS: std::sync::LazyLock<Vec<Registration>> =
        std::sync::LazyLock::new(|| DECLARED.iter().map(Registration::declared).collect());
    REGISTRATIONS.iter().chain(ROWS.iter())
}

pub(super) fn declared(id: &str) -> Option<&'static CaptureRead> {
    DECLARED.iter().find(|read| read.id == id)
}

pub(crate) fn declarations() -> Vec<RecipeDescriptor> {
    registered_declarations().to_vec()
}

/// Registrations and their compiled statements are immutable for this binary.
pub(super) fn registered_declarations() -> &'static [RecipeDescriptor] {
    static INSTALLED: std::sync::LazyLock<Vec<RecipeDescriptor>> =
        std::sync::LazyLock::new(|| registrations().map(Registration::descriptor).collect());
    &INSTALLED
}

/// Discovery has already observed the native platform. Derive its routes from the same registrations without
/// equating this platform filter with live permissions, retained evidence or production work qualification.
pub(super) fn collections_for(resource: &SharedResourceIdentity, edition: i64) -> Vec<TelemetryCollection> {
    let subject = CollectionSubject::Shared { resource: resource.clone() };
    let mut collections = Vec::new();
    for registration in registrations() {
        if registration.subjects.iter().any(|kind| kind.accepts(&subject)) && registration.native.advertised_on(edition)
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
        return Err(culprit_read::invalid_source());
    };
    DeadlockSelection::new(&request.subject, from, until, &request.budget, profiled)
}

pub(super) fn managed_instance_selection(request: &CollectionRequest) -> Result<ManagedInstanceSelection> {
    if request.collection() != TelemetryCollection::ResourceHistory {
        return Err(culprit_read::invalid_source());
    }
    ManagedInstanceSelection::new(&request.subject, request.bounds()?, &request.budget)
}

pub(super) fn resource_history_selection(request: &CollectionRequest) -> Result<ResourceHistorySelection> {
    if request.collection() != TelemetryCollection::ResourceHistory {
        return Err(culprit_read::invalid_source());
    }
    ResourceHistorySelection::new(request.subject.clone(), request.bounds()?, request.budget.clone())
}

pub(super) fn history_selection(request: &CollectionRequest) -> Result<HistorySelection> {
    let CollectionSelection::QueryHistory { from, until } = &request.selection else {
        return Err(culprit_read::invalid_source());
    };
    HistorySelection::new(from, until, request.budget.clone())
}

pub(super) fn plan_collection(request: &CollectionRequest) -> Result<MssqlCollectionPlan> {
    request.validate()?;
    let recipe = registrations().find(|recipe| recipe.accepts(request)).ok_or_else(|| {
        culprit_model::Error::new(culprit_model::ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
    })?;
    let bounded = recipe.bounded_request(request);
    bounded.budget.validate()?;
    Ok(match recipe.constructor {
        Constructor::Declared(read) => MssqlCollectionPlan::Declared(read, bounded),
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
