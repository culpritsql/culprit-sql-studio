//! Native budgets used both to advertise a recipe and to bound the actual reader.
use super::CaptureLimit;
use crate::{local_point::LocalPoint, resources::processor_capture::ProcessorRead};
use culprit_protocol::CollectionBudget;

pub const ACTIVITY: CaptureLimit =
    CaptureLimit::Source(crate::activity::reads::held::telemetry::participants::census_budget);
pub const AGENT_JOBS: CaptureLimit = CaptureLimit::Source(crate::agent_jobs::reads::bounded_budget);
pub const BACKUP_HISTORY: CaptureLimit = CaptureLimit::Source(crate::backup_history::reads::bounded_budget);
pub const BLOCKING: CaptureLimit =
    CaptureLimit::Source(crate::activity::reads::held::telemetry::participants::blocking_budget);
pub const CACHE_ENTRY_MEMORY: CaptureLimit =
    CaptureLimit::Source(crate::plan_cache::reads::cache_entry_memory::bounded_budget);
pub const CATALOG: CaptureLimit = CaptureLimit::Source(catalog);
impl crate::catalog::capture::CatalogRead {
    pub const fn capture_limit(self) -> CaptureLimit {
        match self {
            Self::Indexes | Self::Columns | Self::Statistics => CaptureLimit::Source(paged_catalog),
            _ => CATALOG,
        }
    }
}
pub const CHANGE_CAPTURE: CaptureLimit = CaptureLimit::Source(crate::operations::reads::change_capture::bounded_budget);
pub const CLEANUP: CaptureLimit = CaptureLimit::Source(cleanup);
pub const COLUMNSTORE_ROWGROUPS: CaptureLimit =
    CaptureLimit::Source(crate::catalog::reads::columnstore_rowgroups::capture::bounded_budget);
pub const COMPILATION: CaptureLimit = CaptureLimit::Inclusive(crate::query_store::reads::compilation::bounded_budget);
pub const COMPILER_ADMISSION: CaptureLimit =
    CaptureLimit::Source(crate::activity::reads::held::telemetry::resources::compiler_budget);
pub const CURRENT_EXECUTION_PROFILE: CaptureLimit =
    CaptureLimit::Source(crate::activity::reads::held::telemetry::statements::execution_budget);
pub const CURRENT_REQUEST_WORK: CaptureLimit =
    CaptureLimit::Source(crate::activity::reads::held::telemetry::statements::request_budget);
pub const DATABASE_DEADLOCKS: CaptureLimit = CaptureLimit::Source(database_deadlocks);
pub const EXTENDED_EVENTS: CaptureLimit = CaptureLimit::Source(crate::native_failures::reads::bounded_budget);
pub const FOCUSED_PAGE_WAITS: CaptureLimit =
    CaptureLimit::Source(crate::request_work::page_waits::budget::focused_budget);
pub const FULL_TEXT_POPULATIONS: CaptureLimit =
    CaptureLimit::Source(crate::catalog::reads::full_text_populations::capture::bounded_budget);
pub const HYPERSCALE_LOG_COMPONENTS: CaptureLimit =
    CaptureLimit::Source(crate::resources::hyperscale_log_components::bounded_budget);
pub const LOCAL_POINT: CaptureLimit = CaptureLimit::Inclusive(crate::local_point::database_counter_budget);
pub const MANAGED_INSTANCE: CaptureLimit = CaptureLimit::Inclusive(crate::resources::managed_instance::bounded_budget);
pub const MEMORY_FAILURE: CaptureLimit = CaptureLimit::Source(memory_failure);
pub const NUMA_NODES: CaptureLimit = CaptureLimit::Inclusive(numa_nodes);
pub const OPERATIONAL: CaptureLimit = CaptureLimit::Inclusive(operational);
pub const PAGE_HOLDERS: CaptureLimit =
    CaptureLimit::Source(crate::activity::reads::held::page_targets::holders::bounded_budget);
pub const PAGE_WAITS: CaptureLimit = CaptureLimit::Source(crate::request_work::page_waits::budget::bounded_budget);
pub const PAGE_WRITERS: CaptureLimit = CaptureLimit::Source(crate::request_work::page_waits::budget::writer_budget);
pub const POOL_CURRENT: CaptureLimit = WAIT_COUNTER;
pub const POOL_OPERATIONAL: CaptureLimit = CaptureLimit::Source(pool_operational);
pub const POOL_SETTINGS: CaptureLimit = CaptureLimit::Inclusive(crate::resources::pool::settings::bounded_budget);
pub const PROCESS_CPU: CaptureLimit = CaptureLimit::Inclusive(process_cpu);
pub const QUERY_TUNING: CaptureLimit = CaptureLimit::Source(query_tuning);
pub const READABLE_SECONDARY_RECOVERY: CaptureLimit =
    CaptureLimit::Source(crate::activity::reads::held::telemetry::recovery::bounded_budget);
pub const REPLICATION: CaptureLimit = CaptureLimit::Source(crate::replication::reads::capture::bounded_budget);
pub const RESOURCE_HISTORY: CaptureLimit = CaptureLimit::Source(resource_history);
pub const QUERY_HISTORY: CaptureLimit = CaptureLimit::Inclusive(query_history);
pub const REQUEST_MEMORY: CaptureLimit = CaptureLimit::Source(crate::scan::areas::request_memory::bounded_budget);
pub const RETAINED_DEFINITIONS: CaptureLimit =
    CaptureLimit::Inclusive(crate::plan_cache::reads::capture::retained_definitions::bounded_budget);
pub const SETTINGS: CaptureLimit = CaptureLimit::Inclusive(crate::catalog::settings::bounded_budget);
pub const SHARED_DEADLOCKS: CaptureLimit = CaptureLimit::Source(shared_deadlocks);
pub const SUSPECT_PAGES: CaptureLimit = CaptureLimit::Inclusive(suspect_pages);
pub const TABLE_MEMORY: CaptureLimit =
    CaptureLimit::Source(crate::catalog::reads::table_memory::capture::bounded_budget);
pub const TASK_SPACE: CaptureLimit = CaptureLimit::Source(crate::scan::areas::task_space::bounded_budget);
pub const WAIT_COUNTER: CaptureLimit = CaptureLimit::Inclusive(crate::resources::counter_capture::wait_budget);
pub const WORKER_STARVATION: CaptureLimit =
    CaptureLimit::Source(crate::activity::reads::held::telemetry::resources::worker_budget);

fn resource_history(requested: &CollectionBudget) -> CollectionBudget {
    // At most eight pages. Each pool page can cost a pressure check, an anchor check and the samples.
    const PAGES: u32 = 8;
    const READER_QUERIES: u32 = 8 + 3 * PAGES;
    const PAGE_BYTES: u32 = 1024 * 1024;
    CollectionBudget {
        page_rows: requested.page_rows.min(250),
        page_bytes: requested.page_bytes.min(PAGE_BYTES),
        total_bytes: requested.total_bytes.min(PAGES * PAGE_BYTES),
        max_pages: requested.max_pages.min(PAGES),
        max_queries: requested.max_queries.min(READER_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(10_000),
        ..requested.clone()
    }
}

fn cleanup(requested: &CollectionBudget) -> CollectionBudget {
    use crate::operations::reads::cleanup::{MAX_READER_QUERIES, MAX_RECORDS};
    const MAX_PAGE_BYTES: u32 = 32 * 1024;
    CollectionBudget {
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_RECORDS),
        page_rows: requested.page_rows.min(MAX_RECORDS),
        page_bytes: requested.page_bytes.min(MAX_PAGE_BYTES),
        total_bytes: requested.total_bytes.min(MAX_PAGE_BYTES),
        max_pages: requested.max_pages.min(MAX_RECORDS),
        max_queries: requested.max_queries.min(MAX_READER_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(15_000),
        ..requested.clone()
    }
}

const EVENT_PAGE_ROWS: u32 = 50;
const INSTANCE_EVENT_ROWS: u32 = 50;
const SHARED_READER_QUERIES: u32 = 8;
const DATABASE_READER_QUERIES: u32 = 12;
const SHARED_TOTAL_BYTES: u32 = 16 * 1024 * 1024;
const SHARED_STATEMENT_TIMEOUT_MS: u32 = 1_000;
const SHARED_TOTAL_TIMEOUT_MS: u32 = 15_000;

fn shared_deadlocks(requested: &CollectionBudget) -> CollectionBudget {
    event_budget(requested, SHARED_READER_QUERIES, INSTANCE_EVENT_ROWS)
}
fn database_deadlocks(requested: &CollectionBudget) -> CollectionBudget {
    event_budget(requested, DATABASE_READER_QUERIES, crate::deadlock_history::DATABASE_RING_EVENTS)
}
fn event_budget(requested: &CollectionBudget, query_limit: u32, event_limit: u32) -> CollectionBudget {
    CollectionBudget {
        page_rows: requested.page_rows.min(EVENT_PAGE_ROWS),
        max_snapshot_rows: requested.max_snapshot_rows.min(event_limit),
        max_pages: requested.max_pages.min(event_limit),
        total_bytes: requested.total_bytes.min(SHARED_TOTAL_BYTES),
        max_queries: requested.max_queries.min(query_limit),
        statement_timeout_ms: requested.statement_timeout_ms.min(SHARED_STATEMENT_TIMEOUT_MS),
        total_timeout_ms: requested.total_timeout_ms.min(SHARED_TOTAL_TIMEOUT_MS),
        ..requested.clone()
    }
}

fn query_tuning(requested: &CollectionBudget) -> CollectionBudget {
    // Boxed: profile1 + original/final authority3+3 + clocks2 + layout1 + four native families4
    // + five existing optional-read pressure admissions5. Azure retains its original15 dispatch path.
    const MAX_READER_QUERIES: u32 = 19;
    const MAX_ROWS: u32 = 128;
    const PAGE_ROWS: u32 = 32;
    const PAGE_BYTES: u32 = 64 * 1024;
    const TOTAL_BYTES: u32 = 256 * 1024;

    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_READER_QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_ROWS),
        page_rows: requested.page_rows.min(PAGE_ROWS),
        page_bytes: requested.page_bytes.min(PAGE_BYTES),
        max_pages: requested.max_pages.min(MAX_ROWS),
        total_bytes: requested.total_bytes.min(TOTAL_BYTES),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(15_000),
        ..requested.clone()
    }
}

fn pool_operational(caller: &CollectionBudget) -> CollectionBudget {
    // Azure profile1 + three native anchor/process/roster observations3x3 + five pressure admissions5
    // + clerks1/scheduler-layout+rows2/counters1/files1/tempdb1 = 21.
    const MAX_READER_QUERIES: u32 = 21;
    const MAX_CURRENT_ROWS: u32 = 10_000;
    const MAX_PAGE_BYTES: u32 = 512 * 1024;
    const MAX_TOTAL_BYTES: u32 = 8 * 1024 * 1024;
    const STATEMENT_TIMEOUT_MS: u32 = 1000;
    const TOTAL_TIMEOUT_MS: u32 = 15_000;
    CollectionBudget {
        max_queries: caller.max_queries.min(MAX_READER_QUERIES),
        max_snapshot_rows: caller.max_snapshot_rows.min(MAX_CURRENT_ROWS),
        page_rows: caller.page_rows.min(MAX_CURRENT_ROWS),
        page_bytes: caller.page_bytes.min(MAX_PAGE_BYTES),
        total_bytes: caller.total_bytes.min(MAX_TOTAL_BYTES),
        statement_timeout_ms: caller.statement_timeout_ms.min(STATEMENT_TIMEOUT_MS),
        total_timeout_ms: caller.total_timeout_ms.min(TOTAL_TIMEOUT_MS),
        ..caller.clone()
    }
}

fn operational(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(36),
        max_snapshot_rows: requested.max_snapshot_rows.min(512),
        page_rows: requested.page_rows.min(128),
        page_bytes: requested.page_bytes.min(256 * 1024),
        total_bytes: requested.total_bytes.min(4 * 1024 * 1024),
        max_pages: requested.max_pages.min(64),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(15_000),
        ..requested.clone()
    }
}

fn query_history(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        page_rows: requested.page_rows.min(500),
        page_bytes: requested.page_bytes.min(8 * 1024 * 1024),
        total_bytes: requested.total_bytes.min(64 * 1024 * 1024),
        max_queries: requested.max_queries.min(128),
        max_pages: requested.max_pages.min(32),
        max_sql_bytes: requested.max_sql_bytes.min(256 * 1024),
        max_plan_bytes: requested.max_plan_bytes.min(2 * 1024 * 1024),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_500),
        total_timeout_ms: requested.total_timeout_ms.min(15_000),
        ..requested.clone()
    }
}

fn catalog(requested: &CollectionBudget) -> CollectionBudget {
    const CATALOG_READER_QUERIES: u32 = 12;
    CollectionBudget {
        max_queries: requested.max_queries.min(CATALOG_READER_QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min(10_000),
        page_rows: requested.page_rows.min(250),
        page_bytes: requested.page_bytes.min(4 * 1024 * 1024),
        total_bytes: requested.total_bytes.min(32 * 1024 * 1024),
        max_pages: requested.max_pages.min(64),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(10_000),
        ..requested.clone()
    }
}

fn paged_catalog(requested: &CollectionBudget) -> CollectionBudget {
    // At most ten native pages, each charged once for admission and once for
    // the seek. Keep the existing statement and whole-capture deadlines.
    const MAX_NATIVE_PAGES: u32 = 10;
    const AUTHORITY_AND_RECHECK: u32 = 10;
    CollectionBudget {
        max_queries: requested.max_queries.min(AUTHORITY_AND_RECHECK + 2 * MAX_NATIVE_PAGES),
        ..catalog(requested)
    }
}

fn memory_failure(caller: &CollectionBudget) -> CollectionBudget {
    const OBSERVATION_CLOCKS: u32 = 2;
    crate::scan::areas::memory_failures::bounded_budget(caller, OBSERVATION_CLOCKS)
}

fn process_cpu(caller: &CollectionBudget) -> CollectionBudget {
    ProcessorRead::ProcessCpu.budget(caller)
}
fn numa_nodes(caller: &CollectionBudget) -> CollectionBudget {
    ProcessorRead::NumaNodes.budget(caller)
}
fn suspect_pages(caller: &CollectionBudget) -> CollectionBudget {
    LocalPoint::SuspectPages.budget(caller)
}
