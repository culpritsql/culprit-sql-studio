//! Physical SQL Server recipes advertised by the installed readers. The host attaches its union
//! selector, subject and purpose. The reader supplies the same limits used to open the native source.
use crate::capture_budgets as budgets;
use culprit_mssql_knowledge::read_sources;
use culprit_protocol::CollectionBudget;

#[derive(Clone, Copy)]
pub struct NativeRecipe {
    pub id: &'static str,
    pub version: u32,
    pub editions: &'static [i64],
    bound: fn(&CollectionBudget) -> CollectionBudget,
}

impl NativeRecipe {
    const fn new(id: &'static str, version: u32) -> Self {
        Self { id, version, editions: &[], bound: Clone::clone }
    }
    const fn declared(recipe: read_sources::Recipe) -> Self {
        Self::new(recipe.id, recipe.version)
    }
    const fn on_editions(mut self, editions: &'static [i64]) -> Self {
        self.editions = editions;
        self
    }
    const fn bounded(mut self, bound: fn(&CollectionBudget) -> CollectionBudget) -> Self {
        self.bound = bound;
        self
    }
    pub fn budget(&self) -> CollectionBudget {
        (self.bound)(&CollectionBudget::upper_limits())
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

pub const READABLE_SECONDARY_RECOVERY: NativeRecipe =
    NativeRecipe::declared(read_sources::replication::READABLE_SECONDARY_RECOVERY_RECIPE)
        .on_editions(&[3])
        .bounded(budgets::readable_secondary_recovery);
pub const CURRENT_EXECUTION_PROFILE: NativeRecipe = NativeRecipe::new("mssql.current-execution-profile", 3)
    .on_editions(&[2, 3, 4, 5, 8])
    .bounded(budgets::current_execution_profile);
pub const WORKER_STARVATION: NativeRecipe =
    NativeRecipe::new("mssql.worker-starvation", 1).on_editions(&[2, 3, 4, 5, 8]).bounded(budgets::worker_starvation);
pub const DATABASE_PERFORMANCE_COUNTERS: NativeRecipe =
    NativeRecipe::new("mssql.database-performance-counters", 3).on_editions(&[2, 3, 4]).bounded(budgets::local_point);
pub const SUSPECT_PAGES: NativeRecipe = NativeRecipe::new(SUSPECT_RECIPE.id, SUSPECT_RECIPE.version)
    .on_editions(SUSPECT_EDITIONS)
    .bounded(budgets::suspect_pages);
pub const AGENT_JOBS: NativeRecipe = NativeRecipe::new("mssql.agent-jobs", 2).bounded(budgets::agent_jobs);
pub const HYPERSCALE_LOG_COMPONENTS: NativeRecipe = NativeRecipe::new("mssql.hyperscale-log-components", 4)
    .on_editions(&[5])
    .bounded(budgets::hyperscale_log_components);
pub const QUERY_HISTORY: NativeRecipe = NativeRecipe::declared(read_sources::query_store::QUERY_HISTORY_RECIPE);
pub const RESOURCE_HISTORY: NativeRecipe = NativeRecipe::declared(read_sources::resources::RESOURCE_HISTORY_RECIPE);
pub const MANAGED_INSTANCE_RESOURCE_HISTORY: NativeRecipe =
    NativeRecipe::declared(read_sources::resources::MANAGED_INSTANCE_RESOURCE_HISTORY_RECIPE)
        .on_editions(&[culprit_mssql_knowledge::platform::ENGINE_EDITION_MANAGED_INSTANCE])
        .bounded(culprit_mssql_knowledge::resources::managed_instance::bounded_budget);
pub const POOL_RESOURCE_HISTORY: NativeRecipe =
    NativeRecipe::declared(read_sources::resources::POOL_RESOURCE_HISTORY_RECIPE);
pub const DEADLOCK_HISTORY: NativeRecipe =
    NativeRecipe::new("mssql.deadlock-history", 3).bounded(budgets::database_deadlocks);
pub const SYSTEM_HEALTH_DEADLOCKS: NativeRecipe = NativeRecipe::new("mssql.system-health-deadlocks", 3)
    .on_editions(culprit_mssql_knowledge::platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(budgets::shared_deadlocks);
pub const ACTIVITY: NativeRecipe =
    NativeRecipe::declared(read_sources::activity::ACTIVITY_RECIPE).bounded(budgets::activity);
pub const INSTANCE_ACTIVITY: NativeRecipe = NativeRecipe::declared(read_sources::activity::INSTANCE_ACTIVITY_RECIPE)
    .on_editions(culprit_mssql_knowledge::platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(budgets::activity);
pub const BLOCKING: NativeRecipe =
    NativeRecipe::declared(read_sources::activity::BLOCKING_RECIPE).on_editions(&[3]).bounded(budgets::blocking);
pub const PAGE_WAIT_TARGETS: NativeRecipe =
    NativeRecipe::declared(read_sources::activity::PAGE_WAIT_TARGETS_RECIPE).bounded(budgets::page_waits);
pub const PAGE_WAIT_TASKS: NativeRecipe =
    NativeRecipe::declared(read_sources::activity::PAGE_WAIT_TASKS_RECIPE).bounded(budgets::page_waits);
pub const SHARED_TEMPDB_PAGE_WAIT_TARGETS: NativeRecipe =
    NativeRecipe::declared(read_sources::activity::SHARED_TEMPDB_PAGE_WAIT_TARGETS_RECIPE).bounded(budgets::page_waits);
pub const FOCUSED_PAGE_WAIT: NativeRecipe =
    NativeRecipe::new("mssql.focused-page-wait", 4).bounded(budgets::focused_page_waits);
pub const FOCUSED_PAGE_TASK_HOLDERS: NativeRecipe =
    NativeRecipe::new("mssql.focused-page-task-holders", 4).bounded(budgets::page_holders);
pub const FOCUSED_PAGE_WAIT_WRITERS: NativeRecipe =
    NativeRecipe::new("mssql.focused-page-wait-writers", 5).bounded(budgets::page_writers);
pub const FOCUSED_SHARED_TEMPDB_PAGE_WAIT: NativeRecipe =
    NativeRecipe::new("mssql.focused-shared-tempdb-page-wait", 5).bounded(budgets::focused_page_waits);
pub const FOCUSED_COMPILER_ADMISSION: NativeRecipe =
    NativeRecipe::new("mssql.focused-compiler-admission", 4).bounded(budgets::compiler_admission);
pub const FOCUSED_SHARED_COMPILER_ADMISSION: NativeRecipe =
    NativeRecipe::new("mssql.focused-shared-compiler-admission", 4).bounded(budgets::compiler_admission);
pub const CURRENT_REQUEST_MEMORY: NativeRecipe =
    NativeRecipe::new("mssql.current-request-memory", 7).bounded(budgets::request_memory);
pub const CURRENT_REQUEST_WORK: NativeRecipe =
    NativeRecipe::new("mssql.current-request-work", 2).bounded(budgets::current_request_work);
pub const FOCUSED_REQUEST_MEMORY: NativeRecipe =
    NativeRecipe::new("mssql.focused-request-memory", 7).bounded(budgets::request_memory);
pub const CACHE_ENTRY_MEMORY: NativeRecipe =
    NativeRecipe::new("mssql.cache-entry-memory", 3).bounded(budgets::cache_entry_memory);
pub const TASK_SPACE: NativeRecipe = NativeRecipe::new("mssql.task-space", 6).bounded(budgets::task_space);
pub const CLEANUP: NativeRecipe =
    NativeRecipe::new("mssql.cleanup", 5).on_editions(&[2, 3, 4, 5, 8]).bounded(budgets::cleanup);
pub const TABLE_MEMORY: NativeRecipe = NativeRecipe::new("mssql.table-memory", 2).bounded(budgets::table_memory);
pub const COLUMNSTORE_ROWGROUPS: NativeRecipe =
    NativeRecipe::new("mssql.columnstore-rowgroups", 3).bounded(budgets::columnstore_rowgroups);
pub const FULL_TEXT_POPULATIONS: NativeRecipe =
    NativeRecipe::new("mssql.full-text-populations", 2).bounded(budgets::full_text_populations);
pub const CDC: NativeRecipe = NativeRecipe::new("mssql.cdc", 3).bounded(budgets::change_capture);
pub const CHANGE_FEED: NativeRecipe = NativeRecipe::new("mssql.change-feed", 2).bounded(budgets::change_capture);
pub const BACKUP_HISTORY: NativeRecipe =
    NativeRecipe::new("mssql.backup-history", 3).on_editions(&[2, 3, 4, 5, 8]).bounded(budgets::backup_history);
pub const OPERATIONAL: NativeRecipe =
    NativeRecipe::new("mssql.operational", 13).on_editions(&[2, 3, 4, 5, 8]).bounded(budgets::operational);
pub const PROCESS_CPU: NativeRecipe =
    NativeRecipe::new("mssql.process-cpu", 1).on_editions(&[2, 3, 4]).bounded(budgets::process_cpu);
pub const NUMA_NODES: NativeRecipe = NativeRecipe::new("mssql.numa-nodes", 1)
    .on_editions(culprit_mssql_knowledge::platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(budgets::numa_nodes);
pub const POOL_OPERATIONAL: NativeRecipe = NativeRecipe::new("mssql.pool-operational", 2)
    .on_editions(&[culprit_mssql_knowledge::platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(budgets::pool_operational);
pub const SHARED_OPERATIONAL: NativeRecipe =
    NativeRecipe::new("mssql.shared-operational", 13).bounded(budgets::operational);
pub const MEMORY_FAILURES: NativeRecipe = NativeRecipe::new("mssql.memory-failures", 3)
    .on_editions(&[
        culprit_mssql_knowledge::platform::ENGINE_EDITION_AZURE_SQL_DATABASE,
        culprit_mssql_knowledge::platform::ENGINE_EDITION_MANAGED_INSTANCE,
    ])
    .bounded(budgets::memory_failure);
pub const NATIVE_FAILURES: NativeRecipe = NativeRecipe::new("mssql.native-failures", 1)
    .on_editions(culprit_mssql_knowledge::platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(budgets::extended_events);
pub const DATABASE_NATIVE_FAILURES: NativeRecipe = NativeRecipe::new("mssql.database-native-failures", 1)
    .on_editions(&[culprit_mssql_knowledge::platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(budgets::extended_events);
pub const PLAN_CACHE_SUMMARY: NativeRecipe =
    NativeRecipe::declared(read_sources::query_store::PLAN_CACHE_SUMMARY_RECIPE);
pub const MISSING_INDEXES: NativeRecipe = NativeRecipe::declared(read_sources::catalog::MISSING_INDEXES_RECIPE)
    .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
    .bounded(budgets::catalog);
pub const TUNING: NativeRecipe = NativeRecipe::new("mssql.tuning", 4).bounded(budgets::query_tuning);
pub const POOL_WAIT_COUNTERS: NativeRecipe = NativeRecipe::new("mssql.pool-wait-counters", 1)
    .on_editions(&[culprit_mssql_knowledge::platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(budgets::pool_current);
pub const WAIT_COUNTERS: NativeRecipe = NativeRecipe::new("mssql.wait-counters", 3)
    .on_editions(&[culprit_mssql_knowledge::platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(budgets::wait_counter);
pub const INSTANCE_WAIT_COUNTERS: NativeRecipe = NativeRecipe::new("mssql.instance-wait-counters", 2)
    .on_editions(culprit_mssql_knowledge::platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(budgets::wait_counter);
pub const REPLICATION: NativeRecipe =
    NativeRecipe::declared(read_sources::replication::REPLICATION_RECIPE).bounded(budgets::replication);
pub const SETTINGS: NativeRecipe =
    NativeRecipe::new("mssql.settings", 8).bounded(culprit_mssql_knowledge::catalog::settings::bounded_budget);
pub const RESOURCE_POOL_SETTINGS: NativeRecipe = NativeRecipe::new("mssql.resource-pool-settings", 1)
    .on_editions(&[5])
    .bounded(culprit_mssql_knowledge::resources::pool::settings::bounded_budget);
pub const STATEMENT_GRANTS: NativeRecipe = NativeRecipe::declared(read_sources::activity::STATEMENT_GRANTS_RECIPE);
pub const INDEX_OPERATIONS: NativeRecipe =
    NativeRecipe::new("mssql.index-operations", 3).on_editions(&[2, 3, 4, 5, 8]).bounded(budgets::catalog);
pub const TABLES: NativeRecipe = NativeRecipe::declared(read_sources::catalog::TABLES_RECIPE)
    .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
    .bounded(budgets::catalog);
pub const FOREIGN_KEYS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::FOREIGN_KEYS_RECIPE)
    .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
    .bounded(budgets::catalog);
pub const COLUMNS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::COLUMNS_RECIPE)
    .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
    .bounded(budgets::catalog);
pub const STATISTICS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::STATISTICS_RECIPE)
    .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
    .bounded(budgets::catalog);
pub const INDEXES: NativeRecipe = NativeRecipe::declared(read_sources::catalog::INDEXES_RECIPE)
    .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
    .bounded(budgets::catalog);
pub const CHECK_CONSTRAINTS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::CHECK_CONSTRAINTS_RECIPE)
    .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
    .bounded(budgets::catalog);
pub const QUERY_COMPILATION: NativeRecipe =
    NativeRecipe::declared(read_sources::query_store::QUERY_COMPILATION_RECIPE).bounded(budgets::compilation);
pub const CACHED_RUNTIME: NativeRecipe = NativeRecipe::declared(read_sources::query_store::CACHED_RUNTIME_RECIPE);
pub const OBJECTS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::OBJECTS_RECIPE)
    .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
    .bounded(budgets::catalog);
pub const TRIGGERS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::TRIGGERS_RECIPE)
    .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
    .bounded(budgets::catalog);
pub const PARTITIONS: NativeRecipe = NativeRecipe::declared(read_sources::catalog::PARTITIONS_RECIPE)
    .on_editions(culprit_mssql_knowledge::catalog::EDITIONS)
    .bounded(budgets::catalog);
pub const CACHED_DEFINITIONS: NativeRecipe =
    NativeRecipe::declared(read_sources::query_store::CACHED_DEFINITIONS_RECIPE);
pub const RETAINED_PLANS: NativeRecipe =
    NativeRecipe::declared(read_sources::query_store::RETAINED_PLANS_RECIPE).bounded(budgets::retained_definitions);
