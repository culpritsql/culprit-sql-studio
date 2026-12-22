//! Physical SQL Server capture declarations. Workspace binds the host's selector and
//! subjects, and the driver charges session setup when the read excludes that work.
use crate::{catalog::capture::CatalogRead, platform, read_sources};
use culprit_protocol::CollectionBudget;

mod guard;
pub mod limits;
pub use guard::GuardedRead;

/// Source limits count the native queries before session setup. Inclusive limits
/// already constrain the complete request, including the driver's session batch.
#[derive(Clone, Copy)]
pub enum CaptureLimit {
    Source(fn(&CollectionBudget) -> CollectionBudget),
    Inclusive(fn(&CollectionBudget) -> CollectionBudget),
}

#[derive(Clone, Copy)]
pub struct NativeRecipe {
    pub id: &'static str,
    pub version: u32,
    pub editions: &'static [i64],
    pub limit: CaptureLimit,
    pub guard: Option<GuardedRead>,
}

impl NativeRecipe {
    const fn new(id: &'static str, version: u32) -> Self {
        Self { id, version, editions: &[], limit: CaptureLimit::Inclusive(Clone::clone), guard: None }
    }
    const fn declared(recipe: read_sources::Recipe) -> Self {
        Self::new(recipe.id, recipe.version)
    }
    const fn guarded(mut self, read: GuardedRead) -> Self {
        self.guard = Some(read);
        self
    }
    const fn on_editions(mut self, editions: &'static [i64]) -> Self {
        self.editions = editions;
        self
    }
    const fn bounded(mut self, limit: CaptureLimit) -> Self {
        self.limit = limit;
        self
    }
    const fn catalog(self, read: CatalogRead) -> Self {
        self.bounded(read.capture_limit()).guarded(GuardedRead::Catalog(read))
    }

    /// Discovery already has a native platform. A collection still needs admission
    /// on the actual source before any of its evidence can be published.
    pub fn advertised_on(&self, edition: i64) -> bool {
        self.editions.is_empty() || self.editions.contains(&edition)
    }
}

const SUSPECT_RECIPE: crate::declared_read::CaptureRecipe<crate::suspect_pages::SuspectPages> =
    crate::suspect_pages::READ.recipe;
const SUSPECT_EDITIONS: &[i64] = &{
    let mut editions = [0; SUSPECT_RECIPE.editions.len()];
    let mut index = 0;
    while index < editions.len() {
        editions[index] = SUSPECT_RECIPE.editions[index] as i64;
        index += 1;
    }
    editions
};

pub const READABLE_SECONDARY_RECOVERY: NativeRecipe =
    NativeRecipe::declared(read_sources::replication::READABLE_SECONDARY_RECOVERY_RECIPE)
        .on_editions(&[platform::ENGINE_EDITION_ENTERPRISE])
        .bounded(limits::READABLE_SECONDARY_RECOVERY)
        .guarded(GuardedRead::ReadableSecondaryRecovery);
pub const CURRENT_EXECUTION_PROFILE: NativeRecipe = NativeRecipe::new("mssql.current-execution-profile", 3)
    .on_editions(platform::CATALOG_EDITIONS)
    .bounded(limits::CURRENT_EXECUTION_PROFILE)
    .guarded(GuardedRead::CurrentExecutionProfile);
pub const WORKER_STARVATION: NativeRecipe = NativeRecipe::new("mssql.worker-starvation", 1)
    .on_editions(platform::CATALOG_EDITIONS)
    .bounded(limits::WORKER_STARVATION)
    .guarded(GuardedRead::WorkerStarvation);
pub const DATABASE_PERFORMANCE_COUNTERS: NativeRecipe = NativeRecipe::new("mssql.database-performance-counters", 3)
    .on_editions(platform::BOXED_EDITIONS)
    .bounded(limits::LOCAL_POINT);
pub const SUSPECT_PAGES: NativeRecipe = NativeRecipe::new(SUSPECT_RECIPE.id, SUSPECT_RECIPE.version)
    .on_editions(SUSPECT_EDITIONS)
    .bounded(limits::SUSPECT_PAGES);
pub const AGENT_JOBS: NativeRecipe = NativeRecipe::new("mssql.agent-jobs", 2).bounded(limits::AGENT_JOBS);
pub const HYPERSCALE_LOG_COMPONENTS: NativeRecipe = NativeRecipe::new("mssql.hyperscale-log-components", 4)
    .on_editions(&[platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(limits::HYPERSCALE_LOG_COMPONENTS)
    .guarded(GuardedRead::HyperscaleLogComponents);
pub const QUERY_HISTORY: NativeRecipe = NativeRecipe::declared(read_sources::query_store::QUERY_HISTORY_RECIPE)
    .bounded(limits::QUERY_HISTORY)
    .guarded(GuardedRead::QueryHistory);
pub const RESOURCE_HISTORY: NativeRecipe = NativeRecipe::declared(read_sources::resources::RESOURCE_HISTORY_RECIPE)
    .on_editions(&[platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(limits::RESOURCE_HISTORY)
    .guarded(GuardedRead::ResourceHistory);
pub const MANAGED_INSTANCE_RESOURCE_HISTORY: NativeRecipe =
    NativeRecipe::declared(read_sources::resources::MANAGED_INSTANCE_RESOURCE_HISTORY_RECIPE)
        .on_editions(&[platform::ENGINE_EDITION_MANAGED_INSTANCE])
        .bounded(limits::MANAGED_INSTANCE);
pub const POOL_RESOURCE_HISTORY: NativeRecipe =
    NativeRecipe::declared(read_sources::resources::POOL_RESOURCE_HISTORY_RECIPE)
        .on_editions(&[platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
        .bounded(limits::RESOURCE_HISTORY)
        .guarded(GuardedRead::PoolResourceHistory);
pub const DEADLOCK_HISTORY: NativeRecipe = NativeRecipe::new("mssql.deadlock-history", 4)
    .bounded(limits::DATABASE_DEADLOCKS)
    .guarded(GuardedRead::DeadlockHistory);
pub const SYSTEM_HEALTH_DEADLOCKS: NativeRecipe = NativeRecipe::new("mssql.system-health-deadlocks", 3)
    .on_editions(platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(limits::SHARED_DEADLOCKS)
    .guarded(GuardedRead::SystemHealthDeadlocks);
pub const ACTIVITY: NativeRecipe = NativeRecipe::declared(read_sources::activity::ACTIVITY_RECIPE)
    .bounded(limits::ACTIVITY)
    .guarded(GuardedRead::Activity);
pub const INSTANCE_ACTIVITY: NativeRecipe = NativeRecipe::declared(read_sources::activity::INSTANCE_ACTIVITY_RECIPE)
    .on_editions(platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(limits::ACTIVITY);
pub const BLOCKING: NativeRecipe = NativeRecipe::declared(read_sources::activity::BLOCKING_RECIPE)
    .on_editions(&[platform::ENGINE_EDITION_ENTERPRISE, platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(limits::BLOCKING)
    .guarded(GuardedRead::Blocking);
pub const PAGE_WAIT_TARGETS: NativeRecipe =
    NativeRecipe::declared(read_sources::activity::PAGE_WAIT_TARGETS_RECIPE).bounded(limits::PAGE_WAITS);
pub const PAGE_WAIT_TASKS: NativeRecipe = NativeRecipe::declared(read_sources::activity::PAGE_WAIT_TASKS_RECIPE)
    .bounded(limits::PAGE_WAITS)
    .guarded(GuardedRead::PageWaitTasks);
pub const SHARED_TEMPDB_PAGE_WAIT_TARGETS: NativeRecipe =
    NativeRecipe::declared(read_sources::activity::SHARED_TEMPDB_PAGE_WAIT_TARGETS_RECIPE).bounded(limits::PAGE_WAITS);
pub const FOCUSED_PAGE_WAIT: NativeRecipe = NativeRecipe::new("mssql.focused-page-wait", 4)
    .bounded(limits::FOCUSED_PAGE_WAITS)
    .guarded(GuardedRead::FocusedPageWait);
pub const FOCUSED_PAGE_TASK_HOLDERS: NativeRecipe = NativeRecipe::new("mssql.focused-page-task-holders", 4)
    .bounded(limits::PAGE_HOLDERS)
    .guarded(GuardedRead::FocusedPageTaskHolders);
pub const FOCUSED_PAGE_WAIT_WRITERS: NativeRecipe = NativeRecipe::new("mssql.focused-page-wait-writers", 5)
    .bounded(limits::PAGE_WRITERS)
    .guarded(GuardedRead::FocusedPageWaitWriters);
pub const FOCUSED_SHARED_TEMPDB_PAGE_WAIT: NativeRecipe = NativeRecipe::new("mssql.focused-shared-tempdb-page-wait", 5)
    .bounded(limits::FOCUSED_PAGE_WAITS)
    .guarded(GuardedRead::FocusedSharedTempDbPageWait);
pub const FOCUSED_COMPILER_ADMISSION: NativeRecipe = NativeRecipe::new("mssql.focused-compiler-admission", 4)
    .bounded(limits::COMPILER_ADMISSION)
    .guarded(GuardedRead::FocusedCompilerAdmission);
pub const FOCUSED_SHARED_COMPILER_ADMISSION: NativeRecipe =
    NativeRecipe::new("mssql.focused-shared-compiler-admission", 4)
        .bounded(limits::COMPILER_ADMISSION)
        .guarded(GuardedRead::FocusedSharedCompilerAdmission);
pub const CURRENT_REQUEST_MEMORY: NativeRecipe = NativeRecipe::new("mssql.current-request-memory", 7)
    .bounded(limits::REQUEST_MEMORY)
    .guarded(GuardedRead::CurrentRequestMemory);
pub const CURRENT_REQUEST_WORK: NativeRecipe = NativeRecipe::new("mssql.current-request-work", 2)
    .bounded(limits::CURRENT_REQUEST_WORK)
    .guarded(GuardedRead::CurrentRequestWork);
pub const FOCUSED_REQUEST_MEMORY: NativeRecipe = NativeRecipe::new("mssql.focused-request-memory", 7)
    .bounded(limits::REQUEST_MEMORY)
    .guarded(GuardedRead::FocusedRequestMemory);
pub const CACHE_ENTRY_MEMORY: NativeRecipe = NativeRecipe::new("mssql.cache-entry-memory", 3)
    .bounded(limits::CACHE_ENTRY_MEMORY)
    .guarded(GuardedRead::CacheEntryMemory);
pub const TASK_SPACE: NativeRecipe =
    NativeRecipe::new("mssql.task-space", 6).bounded(limits::TASK_SPACE).guarded(GuardedRead::TaskSpace);
pub const CLEANUP: NativeRecipe = NativeRecipe::new("mssql.cleanup", 5)
    .on_editions(platform::CATALOG_EDITIONS)
    .bounded(limits::CLEANUP)
    .guarded(GuardedRead::Cleanup);
pub const TABLE_MEMORY: NativeRecipe = NativeRecipe::new("mssql.table-memory", 2).bounded(limits::TABLE_MEMORY);
pub const COLUMNSTORE_ROWGROUPS: NativeRecipe =
    NativeRecipe::new("mssql.columnstore-rowgroups", 3).bounded(limits::COLUMNSTORE_ROWGROUPS);
pub const FULL_TEXT_POPULATIONS: NativeRecipe =
    NativeRecipe::new("mssql.full-text-populations", 2).bounded(limits::FULL_TEXT_POPULATIONS);
pub const CDC: NativeRecipe = NativeRecipe::new("mssql.cdc", 3).bounded(limits::CHANGE_CAPTURE);
pub const CHANGE_FEED: NativeRecipe = NativeRecipe::new("mssql.change-feed", 2).bounded(limits::CHANGE_CAPTURE);
pub const BACKUP_HISTORY: NativeRecipe = NativeRecipe::new("mssql.backup-history", 3)
    .on_editions(platform::CATALOG_EDITIONS)
    .bounded(limits::BACKUP_HISTORY);
pub const OPERATIONAL: NativeRecipe = NativeRecipe::new("mssql.operational", 13)
    .on_editions(platform::CATALOG_EDITIONS)
    .bounded(limits::OPERATIONAL)
    .guarded(GuardedRead::Operational);
pub const PROCESS_CPU: NativeRecipe =
    NativeRecipe::new("mssql.process-cpu", 1).on_editions(platform::BOXED_EDITIONS).bounded(limits::PROCESS_CPU);
pub const NUMA_NODES: NativeRecipe = NativeRecipe::new("mssql.numa-nodes", 1)
    .on_editions(platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(limits::NUMA_NODES);
pub const POOL_OPERATIONAL: NativeRecipe = NativeRecipe::new("mssql.pool-operational", 2)
    .on_editions(&[platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(limits::POOL_OPERATIONAL)
    .guarded(GuardedRead::PoolOperational);
pub const SHARED_OPERATIONAL: NativeRecipe = NativeRecipe::new("mssql.shared-operational", 13)
    .bounded(limits::OPERATIONAL)
    .guarded(GuardedRead::SharedOperational);
pub const MEMORY_FAILURES: NativeRecipe = NativeRecipe::new("mssql.memory-failures", 3)
    .on_editions(&[platform::ENGINE_EDITION_AZURE_SQL_DATABASE, platform::ENGINE_EDITION_MANAGED_INSTANCE])
    .bounded(limits::MEMORY_FAILURE)
    .guarded(GuardedRead::MemoryFailures);
pub const NATIVE_FAILURES: NativeRecipe = NativeRecipe::new("mssql.native-failures", 1)
    .on_editions(platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(limits::EXTENDED_EVENTS);
pub const DATABASE_NATIVE_FAILURES: NativeRecipe = NativeRecipe::new("mssql.database-native-failures", 1)
    .on_editions(&[platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(limits::EXTENDED_EVENTS);
pub const PLAN_CACHE_SUMMARY: NativeRecipe =
    NativeRecipe::declared(read_sources::query_store::PLAN_CACHE_SUMMARY_RECIPE)
        .on_editions(&[platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
        .bounded(limits::CATALOG)
        .guarded(GuardedRead::PlanCacheSummary);
pub const MISSING_INDEXES: NativeRecipe = NativeRecipe::declared(read_sources::catalog::MISSING_INDEXES_RECIPE)
    .on_editions(crate::catalog::EDITIONS)
    .bounded(limits::CATALOG)
    .guarded(GuardedRead::MissingIndexes);
pub const TUNING: NativeRecipe = NativeRecipe::new("mssql.tuning", 4).bounded(limits::QUERY_TUNING);
pub const POOL_WAIT_COUNTERS: NativeRecipe = NativeRecipe::new("mssql.pool-wait-counters", 1)
    .on_editions(&[platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(limits::POOL_CURRENT)
    .guarded(GuardedRead::WaitCounters);
pub const WAIT_COUNTERS: NativeRecipe = NativeRecipe::new("mssql.wait-counters", 3)
    .on_editions(&[platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(limits::WAIT_COUNTER)
    .guarded(GuardedRead::WaitCounters);
pub const INSTANCE_WAIT_COUNTERS: NativeRecipe = NativeRecipe::new("mssql.instance-wait-counters", 2)
    .on_editions(platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(limits::WAIT_COUNTER)
    .guarded(GuardedRead::InstanceWaitCounters);
pub const REPLICATION: NativeRecipe = NativeRecipe::declared(read_sources::replication::REPLICATION_RECIPE)
    .bounded(limits::REPLICATION)
    .guarded(GuardedRead::Replication);
pub const SETTINGS: NativeRecipe =
    NativeRecipe::new("mssql.settings", 8).bounded(limits::SETTINGS).guarded(GuardedRead::Settings);
pub const RESOURCE_POOL_SETTINGS: NativeRecipe = NativeRecipe::new("mssql.resource-pool-settings", 1)
    .on_editions(&[platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(limits::POOL_SETTINGS);
pub const STATEMENT_GRANTS: NativeRecipe = NativeRecipe::declared(read_sources::activity::STATEMENT_GRANTS_RECIPE);
pub const INDEX_OPERATIONS: NativeRecipe = NativeRecipe::new("mssql.index-operations", 3)
    .on_editions(platform::CATALOG_EDITIONS)
    .catalog(CatalogRead::IndexOperations);
pub const TABLES: NativeRecipe = NativeRecipe::declared(read_sources::catalog::TABLES_RECIPE)
    .on_editions(crate::catalog::EDITIONS)
    .catalog(CatalogRead::Tables);
pub const FOREIGN_KEYS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::FOREIGN_KEYS_RECIPE)
    .on_editions(crate::catalog::EDITIONS)
    .catalog(CatalogRead::ForeignKeys);
pub const COLUMNS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::COLUMNS_RECIPE)
    .on_editions(crate::catalog::EDITIONS)
    .catalog(CatalogRead::Columns);
pub const STATISTICS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::STATISTICS_RECIPE)
    .on_editions(crate::catalog::EDITIONS)
    .catalog(CatalogRead::Statistics);
pub const INDEXES: NativeRecipe = NativeRecipe::declared(read_sources::catalog::INDEXES_RECIPE)
    .on_editions(crate::catalog::EDITIONS)
    .catalog(CatalogRead::Indexes);
pub const CHECK_CONSTRAINTS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::CHECK_CONSTRAINTS_RECIPE)
    .on_editions(crate::catalog::EDITIONS)
    .catalog(CatalogRead::CheckConstraints);
pub const QUERY_COMPILATION: NativeRecipe = NativeRecipe::declared(read_sources::query_store::QUERY_COMPILATION_RECIPE)
    .bounded(limits::COMPILATION)
    .guarded(GuardedRead::QueryCompilation);
pub const CACHED_RUNTIME: NativeRecipe = NativeRecipe::declared(read_sources::query_store::CACHED_RUNTIME_RECIPE);
pub const OBJECTS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::OBJECTS_RECIPE)
    .on_editions(crate::catalog::EDITIONS)
    .catalog(CatalogRead::Objects);
pub const TRIGGERS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::TRIGGERS_RECIPE)
    .on_editions(crate::catalog::EDITIONS)
    .catalog(CatalogRead::Triggers);
pub const PARTITIONS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::PARTITIONS_RECIPE)
    .on_editions(crate::catalog::EDITIONS)
    .catalog(CatalogRead::Partitions);
pub const CACHED_DEFINITIONS: NativeRecipe =
    NativeRecipe::declared(read_sources::query_store::CACHED_DEFINITIONS_RECIPE);
pub const RETAINED_PLANS: NativeRecipe = NativeRecipe::declared(read_sources::query_store::RETAINED_PLANS_RECIPE)
    .bounded(limits::RETAINED_DEFINITIONS)
    .guarded(GuardedRead::RetainedPlans);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::EngineEdition;

    #[test]
    fn advertised_platforms_match_the_capabilities_of_their_native_owners() {
        for code in [1, 2, 3, 4, 5, 6, 8, 11, 99] {
            let edition = EngineEdition::from_native(code).unwrap();
            for recipe in [TABLES, INDEX_OPERATIONS, WORKER_STARVATION, CLEANUP, CURRENT_EXECUTION_PROFILE] {
                assert_eq!(recipe.advertised_on(code), edition.supports_catalog(), "{} [{code}]", recipe.id);
            }
            assert_eq!(DATABASE_PERFORMANCE_COUNTERS.advertised_on(code), edition.is_boxed());
            assert_eq!(SUSPECT_PAGES.advertised_on(code), SUSPECT_RECIPE.editions.contains(&(code as u32)));
            assert_eq!(INSTANCE_ACTIVITY.advertised_on(code), edition.supports_instance());
            assert_eq!(MEMORY_FAILURES.advertised_on(code), edition.is_managed());
            assert_eq!(RESOURCE_POOL_SETTINGS.advertised_on(code), edition.is_azure_database());
            assert_eq!(MANAGED_INSTANCE_RESOURCE_HISTORY.advertised_on(code), edition.is_managed_instance());
            assert_eq!(
                BLOCKING.advertised_on(code),
                matches!(code, platform::ENGINE_EDITION_ENTERPRISE | platform::ENGINE_EDITION_AZURE_SQL_DATABASE)
            );
        }
    }
}
