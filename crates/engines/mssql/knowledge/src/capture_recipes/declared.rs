//! One row per capture recipe: what it asks, what it may spend and send, and which native request answers it.
//!
//! The provider's budget and SQL templates and Workspace's registration come from the row, so no other list names the
//! recipe. The rows have no names of their own, so none can be written and left out.
use super::limits;
use super::{CaptureLimit, GuardedRead, NativeRecipe};
use crate::activity::reads::held::{page_targets::holders, telemetry::resources};
use crate::activity::{WaitScope, waits_sql};
use crate::catalog::reads::{columnstore_rowgroups, full_text_populations, missing_indexes, table_memory};
use crate::dataset::MssqlDataset;
use crate::focused_recipe::{self, MssqlFocusedRecipeKind};
use crate::local_point;
use crate::local_source::Detail;
use crate::plan_cache::reads::cache_entry_memory;
use crate::plan_cache::reads::summary::summary_sql;
use crate::platform;
use crate::query_store::reads::tuning;
use crate::read_sources;
use crate::read_sources::activity::{PAGE_WAIT_TARGETS, WORKER_QUEUE};
use crate::read_sources::resources::PERFORMANCE_COUNTERS;
use crate::request_work::page_waits::budget;
use crate::resources::counter_capture;
use crate::resources::numa_nodes::{MSSQL_CPU_NODES_SOURCE, MSSQL_MEMORY_NODES_SOURCE};
use crate::resources::pool;
use crate::resources::processor::{MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, PROCESSOR_TOPOLOGY_SOURCE};
use crate::resources::reads::numa_nodes;
use crate::safety::{Admission, DeclaredSql, Owner, activity, snapshot};
use crate::scan::areas::{request_memory, task_space};
use crate::source_read::MssqlQuestion;
use crate::sources::{self, SCAN_SOURCES};
use crate::suspect_pages;
use culprit_model::SharedResourceKind;
use culprit_protocol::DatasetFields::{self, Native};
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::RecipeSubject;
use culprit_protocol::scan_sources::same_id;

/// Every column is required. A recipe that has no value for one says so in its row.
pub struct CaptureRead {
    pub id: &'static str,
    pub version: u32,
    pub purpose: RecipePurpose,
    /// Leads to the row of the dataset it fills, so the recipe doesn't name the dataset again.
    pub selects: Selects,
    pub subjects: &'static [RecipeSubject],
    /// An empty list means every edition.
    pub editions: &'static [i64],
    /// The sources whose coverage the capture reports.
    pub sources: &'static [&'static str],
    pub limit: CaptureLimit,
    /// Whether the recipe comes with a built-in profile that admits its statements. Without one its cost is unqualified.
    pub builtin_safety: bool,
    /// Whether a cost that was measured on a server can admit the recipe, which only a baseline has.
    pub measured_profile: bool,
    /// Every statement the read can send. A scripted server refuses a read that sends another one, and a row with one
    /// that is never sent.
    pub sql: DeclaredSql,
    pub reader: Reader,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Selects {
    Dataset(DatasetFields<MssqlDataset>),
    /// One source of a dataset, when another recipe fills the rest of it.
    Source(DatasetFields<MssqlDataset>, &'static str),
    Focused(MssqlFocusedRecipeKind),
    Question(MssqlQuestion),
}

/// The native request that answers a recipe. Workspace opens each one, and recipes can share it.
#[derive(Clone, Copy)]
pub enum Reader {
    CacheEntryMemory,
    Cleanup,
    ColumnstoreRowgroups,
    CompilerAdmission,
    Counters,
    FullTextPopulations,
    LocalPoint,
    MissingIndexes,
    Operational,
    PageHolders,
    PagePopulation,
    PageWriters,
    PoolSettings,
    Processors,
    QueryPlan,
    RequestMemory,
    Settings,
    TableMemory,
    TaskSpace,
    WorkerStarvation,
}

impl CaptureRead {
    pub fn native(&'static self) -> NativeRecipe {
        NativeRecipe {
            id: self.id,
            version: self.version,
            editions: self.editions,
            limit: self.limit,
            guard: if self.builtin_safety { Some(GuardedRead::Declared(&self.sql)) } else { None },
        }
    }

    const fn runs_on_shared_resource(&self) -> bool {
        let mut index = 0;
        while index < self.subjects.len() {
            if matches!(self.subjects[index], RecipeSubject::Shared(_)) {
                return true;
            }
            index += 1;
        }
        false
    }
}

pub const DECLARED: &[CaptureRead] = &[
    CaptureRead {
        id: "mssql.focused-compiler-admission",
        version: 4,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::CompilationAdmission),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[sources::COMPILATION_GATEWAYS.name],
        limit: CaptureLimit::Source(resources::compiler_budget),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Activity),
            statements: |admission, _| Ok(activity::compiler(admission)),
        },
        reader: Reader::CompilerAdmission,
    },
    CaptureRead {
        id: "mssql.focused-shared-compiler-admission",
        version: 4,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::CompilationAdmission),
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        sources: &[sources::COMPILATION_GATEWAYS.name],
        limit: CaptureLimit::Source(resources::compiler_budget),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::Endpoint(Detail::Activity),
            statements: |admission, _| Ok(activity::compiler(admission)),
        },
        reader: Reader::CompilerAdmission,
    },
    CaptureRead {
        id: "mssql.page-wait-targets",
        version: 4,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Dataset(Native(MssqlDataset::PageWaitTargets)),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[PAGE_WAIT_TARGETS.id],
        limit: CaptureLimit::Source(budget::bounded_budget),
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::PageLookup),
            statements: |admission, _| Ok(activity::waiting_pages(admission)),
        },
        reader: Reader::PagePopulation,
    },
    CaptureRead {
        id: "mssql.page-wait-tasks",
        version: 5,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::PageWaitTasks),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[PAGE_WAIT_TARGETS.id],
        limit: CaptureLimit::Source(budget::bounded_budget),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::PageLookup),
            statements: |admission, _| Ok(activity::waiting_pages(admission)),
        },
        reader: Reader::PagePopulation,
    },
    CaptureRead {
        id: "mssql.shared-tempdb-page-wait-targets",
        version: 5,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Dataset(Native(MssqlDataset::PageWaitTargets)),
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        sources: &[PAGE_WAIT_TARGETS.id],
        limit: CaptureLimit::Source(budget::bounded_budget),
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::Endpoint(Detail::PageLookup),
            statements: |admission, _| Ok(activity::waiting_tempdb_pages(admission)),
        },
        reader: Reader::PagePopulation,
    },
    CaptureRead {
        id: "mssql.focused-page-wait",
        version: 4,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::PageWait),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[PAGE_WAIT_TARGETS.id],
        limit: CaptureLimit::Source(budget::focused_budget),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::PageLookup),
            statements: |admission, _| Ok(activity::focused_page(admission)),
        },
        reader: Reader::PagePopulation,
    },
    CaptureRead {
        id: "mssql.focused-page-task-holders",
        version: 4,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::PageTaskHolders),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[PAGE_WAIT_TARGETS.id],
        limit: CaptureLimit::Source(holders::bounded_budget),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::PageLookup),
            statements: |admission, _| Ok(activity::page_holders(admission)),
        },
        reader: Reader::PageHolders,
    },
    CaptureRead {
        id: "mssql.focused-page-wait-writers",
        version: 5,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::PageWaitWriters),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[PAGE_WAIT_TARGETS.id],
        limit: CaptureLimit::Source(budget::writer_budget),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::PageLookup),
            statements: |admission, _| Ok(activity::page_writers(admission)),
        },
        reader: Reader::PageWriters,
    },
    CaptureRead {
        id: "mssql.focused-shared-tempdb-page-wait",
        version: 5,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::PageWait),
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        sources: &[PAGE_WAIT_TARGETS.id],
        limit: CaptureLimit::Source(budget::focused_budget),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::Endpoint(Detail::PageLookup),
            statements: |admission, _| Ok(activity::focused_tempdb_page(admission)),
        },
        reader: Reader::PagePopulation,
    },
    CaptureRead {
        id: "mssql.current-request-memory",
        version: 7,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Dataset(Native(MssqlDataset::CurrentRequestMemory)),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[sources::CURRENT_REQUEST_MEMORY.name],
        limit: CaptureLimit::Source(request_memory::bounded_budget),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Activity),
            statements: |_, _| Ok(activity::request_memory()),
        },
        reader: Reader::RequestMemory,
    },
    CaptureRead {
        id: "mssql.focused-request-memory",
        version: 7,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::RequestMemory),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[sources::CURRENT_REQUEST_MEMORY.name],
        limit: CaptureLimit::Source(request_memory::bounded_budget),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Activity),
            statements: |_, _| Ok(activity::request_memory()),
        },
        reader: Reader::RequestMemory,
    },
    CaptureRead {
        id: "mssql.task-space",
        version: 6,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Dataset(Native(MssqlDataset::TaskSpace)),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[sources::TASK_SPACE.name],
        limit: CaptureLimit::Source(task_space::bounded_budget),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::TaskSpace),
            statements: |_, _| Ok(activity::task_space()),
        },
        reader: Reader::TaskSpace,
    },
    CaptureRead {
        id: "mssql.worker-starvation",
        version: 1,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Question(MssqlQuestion::WorkerStarvation),
        subjects: &[
            RecipeSubject::Database,
            RecipeSubject::Shared(SharedResourceKind::Instance),
            RecipeSubject::Shared(SharedResourceKind::Node),
        ],
        editions: platform::CATALOG_EDITIONS,
        sources: &[WORKER_QUEUE.id],
        limit: CaptureLimit::Source(resources::worker_budget),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Activity),
            statements: |_, _| Ok(activity::worker_starvation()),
        },
        reader: Reader::WorkerStarvation,
    },
    CaptureRead {
        id: "mssql.settings",
        version: 8,
        purpose: RecipePurpose::Baseline,
        selects: Selects::Dataset(DatasetFields::Settings),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[
            sources::DATABASE_SETTINGS.name,
            sources::SCOPED_SETTINGS.name,
            sources::SERVER_SETTINGS.name,
            sources::QUERY_STORE_SETTINGS.name,
        ],
        limit: CaptureLimit::Inclusive(crate::catalog::settings::bounded_budget),
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase, Owner::LocalDatabase]),
            statements: |_, _| Ok(snapshot::settings()),
        },
        reader: Reader::Settings,
    },
    CaptureRead {
        id: "mssql.resource-pool-settings",
        version: 1,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Source(DatasetFields::Settings, pool::settings::MSSQL_POOL_SETTINGS_SOURCE),
        subjects: &[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Pool)],
        editions: &[platform::ENGINE_EDITION_AZURE_SQL_DATABASE],
        sources: &[pool::settings::MSSQL_POOL_SETTINGS_SOURCE],
        limit: CaptureLimit::Inclusive(pool::settings::bounded_budget),
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::PoolMember]),
            statements: |_, _| Ok(snapshot::pool_settings()),
        },
        reader: Reader::PoolSettings,
    },
    CaptureRead {
        id: "mssql.memory-failures",
        version: 3,
        purpose: RecipePurpose::Baseline,
        selects: Selects::Dataset(Native(MssqlDataset::MemoryFailures)),
        subjects: &[
            RecipeSubject::Shared(SharedResourceKind::Instance),
            RecipeSubject::Shared(SharedResourceKind::Pool),
        ],
        editions: &[platform::ENGINE_EDITION_AZURE_SQL_DATABASE, platform::ENGINE_EDITION_MANAGED_INSTANCE],
        sources: &[sources::MEMORY_FAILURES.name],
        limit: CaptureLimit::Source(limits::memory_failure),
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::Instance, Owner::Pool]),
            statements: |_, _| Ok(snapshot::memory_failures()),
        },
        reader: Reader::Counters,
    },
    CaptureRead {
        id: "mssql.pool-wait-counters",
        version: 1,
        purpose: RecipePurpose::Baseline,
        selects: Selects::Dataset(Native(MssqlDataset::WaitCounters)),
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Pool)],
        editions: &[platform::ENGINE_EDITION_AZURE_SQL_DATABASE],
        sources: &[sources::WAITS.name],
        limit: CaptureLimit::Inclusive(counter_capture::wait_budget),
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::CurrentPool]),
            statements: |_, _| Ok(vec![waits_sql(WaitScope::ElasticPool)]),
        },
        reader: Reader::Counters,
    },
    CaptureRead {
        id: "mssql.wait-counters",
        version: 3,
        purpose: RecipePurpose::Baseline,
        selects: Selects::Dataset(Native(MssqlDataset::WaitCounters)),
        subjects: &[RecipeSubject::Database],
        editions: &[platform::ENGINE_EDITION_AZURE_SQL_DATABASE],
        sources: &[sources::WAITS.name],
        limit: CaptureLimit::Inclusive(counter_capture::wait_budget),
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase]),
            statements: |_, _| Ok(vec![waits_sql(WaitScope::Database)]),
        },
        reader: Reader::Counters,
    },
    CaptureRead {
        id: "mssql.instance-wait-counters",
        version: 2,
        purpose: RecipePurpose::Baseline,
        selects: Selects::Dataset(Native(MssqlDataset::WaitCounters)),
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: platform::INSTANCE_RESOURCE_EDITIONS,
        sources: &[sources::WAITS.name],
        limit: CaptureLimit::Inclusive(counter_capture::wait_budget),
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::Instance]),
            statements: |_, _| Ok(vec![waits_sql(WaitScope::Server)]),
        },
        reader: Reader::Counters,
    },
    CaptureRead {
        id: "mssql.process-cpu",
        version: 1,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Dataset(Native(MssqlDataset::ProcessCpu)),
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: platform::BOXED_EDITIONS,
        sources: &[PROCESSOR_TOPOLOGY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MSSQL_CPU_HISTORY_SOURCE],
        limit: CaptureLimit::Inclusive(limits::process_cpu),
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::Instance]),
            statements: |_, _| Ok(snapshot::process_cpu()),
        },
        reader: Reader::Processors,
    },
    CaptureRead {
        id: "mssql.numa-nodes",
        version: 1,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Dataset(Native(MssqlDataset::NumaNodes)),
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: platform::INSTANCE_RESOURCE_EDITIONS,
        sources: &[MSSQL_CPU_NODES_SOURCE, MSSQL_MEMORY_NODES_SOURCE],
        limit: CaptureLimit::Inclusive(limits::numa_nodes),
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::Instance]),
            statements: |_, _| Ok(numa_nodes::templates()),
        },
        reader: Reader::Processors,
    },
    CaptureRead {
        id: "mssql.database-performance-counters",
        version: 3,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Dataset(Native(MssqlDataset::DatabasePerformanceCounters)),
        subjects: &[RecipeSubject::Database],
        editions: platform::BOXED_EDITIONS,
        sources: &[PERFORMANCE_COUNTERS.id],
        limit: CaptureLimit::Inclusive(local_point::database_counter_budget),
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::LocalDatabase]),
            statements: |_, _| snapshot::database_counters(),
        },
        reader: Reader::LocalPoint,
    },
    CaptureRead {
        id: suspect_pages::READ.recipe.id,
        version: suspect_pages::READ.recipe.version,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Dataset(Native(MssqlDataset::SuspectPages)),
        subjects: &[RecipeSubject::Database],
        editions: super::SUSPECT_EDITIONS,
        sources: &[suspect_pages::READ.source.name],
        limit: CaptureLimit::Inclusive(limits::suspect_pages),
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::LocalDatabase]),
            statements: |_, _| Ok(snapshot::suspect_pages()),
        },
        reader: Reader::LocalPoint,
    },
    CaptureRead {
        id: read_sources::query_store::PLAN_CACHE_SUMMARY_RECIPE.id,
        version: read_sources::query_store::PLAN_CACHE_SUMMARY_RECIPE.version,
        purpose: RecipePurpose::Baseline,
        selects: Selects::Dataset(Native(MssqlDataset::PlanCacheSummary)),
        subjects: &[RecipeSubject::Database],
        editions: &[platform::ENGINE_EDITION_AZURE_SQL_DATABASE],
        sources: &[read_sources::query_store::PLAN_CACHE_USE.id],
        limit: CaptureLimit::Source(limits::catalog),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase]),
            statements: |_, _| Ok(vec![summary_sql()]),
        },
        reader: Reader::QueryPlan,
    },
    CaptureRead {
        id: read_sources::catalog::MISSING_INDEXES_RECIPE.id,
        version: read_sources::catalog::MISSING_INDEXES_RECIPE.version,
        purpose: RecipePurpose::Baseline,
        selects: Selects::Dataset(Native(MssqlDataset::MissingIndexes)),
        subjects: &[RecipeSubject::Database],
        editions: crate::catalog::EDITIONS,
        sources: &[read_sources::catalog::MISSING_INDEXES.id],
        limit: CaptureLimit::Source(limits::catalog),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase, Owner::LocalDatabase]),
            statements: |_, _| Ok(missing_indexes::templates()),
        },
        reader: Reader::MissingIndexes,
    },
    CaptureRead {
        id: "mssql.tuning",
        version: 4,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Dataset(Native(MssqlDataset::Tuning)),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[
            sources::TUNING_OPTIONS.name,
            sources::TUNING_RECOMMENDATIONS.name,
            sources::FORCED_PLANS.name,
            sources::QUERY_HINTS.name,
        ],
        limit: CaptureLimit::Source(limits::query_tuning),
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase, Owner::LocalDatabase]),
            statements: |_, _| Ok(tuning::native::templates()),
        },
        reader: Reader::QueryPlan,
    },
    CaptureRead {
        id: "mssql.cleanup",
        version: 5,
        purpose: RecipePurpose::Baseline,
        selects: Selects::Dataset(DatasetFields::Cleanup),
        subjects: &[RecipeSubject::Database],
        editions: platform::CATALOG_EDITIONS,
        sources: &[
            sources::OPEN_TRANSACTIONS.name,
            sources::VERSION_STORE.name,
            sources::PERSISTENT_VERSION_STORE.name,
        ],
        limit: CaptureLimit::Source(limits::cleanup),
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| Ok(snapshot::cleanup()),
        },
        reader: Reader::Cleanup,
    },
    CaptureRead {
        id: "mssql.operational",
        version: 13,
        purpose: RecipePurpose::Baseline,
        selects: Selects::Dataset(DatasetFields::Operational),
        subjects: &[RecipeSubject::Database],
        editions: platform::CATALOG_EDITIONS,
        sources: &[
            sources::DATABASE_PROPERTIES.name,
            sources::LOG_CAPACITY.name,
            sources::FILE_CAPACITY.name,
            sources::SEQUENCE_CAPACITY.name,
            sources::SUSPECT_PAGES.name,
            sources::FILE_LATENCY.name,
            sources::PENDING_GRANTS.name,
            sources::WORKER_QUEUE.name,
            sources::COMPILATION_QUEUE.name,
            sources::VERSION_STORE.name,
            sources::OPEN_TRANSACTIONS.name,
            sources::PERSISTENT_VERSION_STORE.name,
            sources::CONFIGURED_LOG_RATES.name,
        ],
        limit: CaptureLimit::Inclusive(limits::operational),
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabaseAndLogRates, Owner::LocalDatabaseAndLogRates]),
            statements: |_, _| Ok(snapshot::operational()),
        },
        reader: Reader::Operational,
    },
    CaptureRead {
        id: "mssql.pool-operational",
        version: 2,
        purpose: RecipePurpose::Baseline,
        selects: Selects::Dataset(DatasetFields::Operational),
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Pool)],
        editions: &[platform::ENGINE_EDITION_AZURE_SQL_DATABASE],
        sources: &[
            sources::MEMORY_CLERKS.name,
            sources::SCHEDULERS.name,
            sources::PERFORMANCE_COUNTERS.name,
            sources::FILE_LATENCY.name,
            sources::TEMP_CAPACITY.name,
        ],
        limit: CaptureLimit::Source(limits::pool_operational),
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::PoolProcess]),
            statements: |_, _| Ok(snapshot::pool_operational()),
        },
        reader: Reader::Operational,
    },
    CaptureRead {
        id: "mssql.shared-operational",
        version: 13,
        purpose: RecipePurpose::Baseline,
        selects: Selects::Dataset(DatasetFields::Operational),
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        sources: &[
            sources::TEMP_CAPACITY.name,
            sources::LOG_CAPACITY.name,
            sources::MEMORY_CLERKS.name,
            sources::TEMPDB_METADATA_MEMORY.name,
            sources::INSTANCE_RESOURCES.name,
            sources::SCHEDULERS.name,
            sources::PERFORMANCE_COUNTERS.name,
            sources::PROCESSOR_TOPOLOGY.name,
            sources::COMPILATION_GATEWAYS.name,
        ],
        limit: CaptureLimit::Inclusive(limits::operational),
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::Instance]),
            statements: |_, _| Ok(snapshot::shared_operational()),
        },
        reader: Reader::Operational,
    },
    CaptureRead {
        id: "mssql.cache-entry-memory",
        version: 3,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::CacheEntryMemory),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[sources::CACHE_ENTRY_MEMORY.name],
        limit: CaptureLimit::Source(cache_entry_memory::bounded_budget),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::Azure(Detail::Authority),
            statements: |_, _| Ok(snapshot::cache_entry_memory()),
        },
        reader: Reader::CacheEntryMemory,
    },
    CaptureRead {
        id: "mssql.table-memory",
        version: 2,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::TableMemory),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[sources::TABLE_MEMORY.name],
        limit: CaptureLimit::Source(table_memory::capture::bounded_budget),
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| Ok(snapshot::selected_object(table_memory::templates())),
        },
        reader: Reader::TableMemory,
    },
    CaptureRead {
        id: "mssql.columnstore-rowgroups",
        version: 3,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::ColumnstoreRowgroups),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[sources::COLUMNSTORE_ROWGROUPS.name],
        limit: CaptureLimit::Source(columnstore_rowgroups::capture::bounded_budget),
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| Ok(snapshot::selected_object(columnstore_rowgroups::templates())),
        },
        reader: Reader::ColumnstoreRowgroups,
    },
    CaptureRead {
        id: "mssql.full-text-populations",
        version: 2,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::FullTextPopulations),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[sources::FULL_TEXT_POPULATIONS.name],
        limit: CaptureLimit::Source(full_text_populations::capture::bounded_budget),
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| Ok(snapshot::selected_object(full_text_populations::templates())),
        },
        reader: Reader::FullTextPopulations,
    },
];

/// The columns that have to agree with another list or row are compared while this crate compiles.
const _: () = {
    let mut index = 0;
    while index < DECLARED.len() {
        let read = &DECLARED[index];
        let mut source = 0;
        while source < read.sources.len() {
            assert!(
                SCAN_SOURCES.archive.accounts_for(read.sources[source]),
                "a declared recipe reports a source that is in neither sources::ALL nor the archive's own list"
            );
            source += 1;
        }
        assert!(
            !read.measured_profile || matches!(read.purpose, RecipePurpose::Baseline),
            "a measured profile admits only a baseline"
        );
        let mut shared = false;
        let mut other = 0;
        while other < DECLARED.len() {
            assert!(other == index || !same_id(read.id, DECLARED[other].id), "two declared recipes have the same ID");
            if let (Selects::Focused(kind), Selects::Focused(asked)) = (read.selects, DECLARED[other].selects) {
                shared |= asked as u8 == kind as u8 && DECLARED[other].runs_on_shared_resource();
            }
            other += 1;
        }
        if let Selects::Focused(kind) = read.selects {
            assert!(
                shared == focused_recipe::rules(kind).shared_execution,
                "a focused question runs on a shared resource only if both its rules and one of its recipes say so"
            );
        }
        index += 1;
    }
};
