//! Native budgets used both to advertise a recipe and to bound the actual reader.
use super::CaptureLimit;
use crate::{local_point::LocalPoint, resources::processor_capture::ProcessorRead};
use culprit_protocol::CollectionBudget;

pub const DATABASE_DEADLOCKS: CaptureLimit = CaptureLimit::Source(database_deadlocks);
pub const MANAGED_INSTANCE: CaptureLimit = CaptureLimit::Inclusive(crate::resources::managed_instance::bounded_budget);
pub const RESOURCE_HISTORY: CaptureLimit = CaptureLimit::Source(resource_history);
pub const QUERY_HISTORY: CaptureLimit = CaptureLimit::Inclusive(query_history);
pub const SHARED_DEADLOCKS: CaptureLimit = CaptureLimit::Source(shared_deadlocks);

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

pub(super) fn cleanup(requested: &CollectionBudget) -> CollectionBudget {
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

pub(super) fn query_tuning(requested: &CollectionBudget) -> CollectionBudget {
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

pub(super) fn pool_operational(caller: &CollectionBudget) -> CollectionBudget {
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

pub(super) fn operational(requested: &CollectionBudget) -> CollectionBudget {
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

const CATALOG_READER_QUERIES: u32 = 12;

/// Before and after its other statements it asks whether the login may see every index.
pub(crate) fn index_operations(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget { max_queries: requested.max_queries.min(CATALOG_READER_QUERIES + 2), ..catalog(requested) }
}

pub(crate) fn catalog(requested: &CollectionBudget) -> CollectionBudget {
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

/// What belongs to the tables of a database, in parts if there are many. A database with more than this keeps the first ones
/// by number, and the capture says how many there are.
///
/// On an emulated SQL Server 2022, which is several times slower than an ordinary one, a part of 500 tables with 1,500
/// indexes took 0.6 to 1.1 s of CPU for the indexes and 0.2 s for the tables.
pub(crate) fn catalog_list(requested: &CollectionBudget) -> CollectionBudget {
    requested.intersection(&CollectionBudget {
        page_rows: 250,
        page_bytes: 4 * 1024 * 1024,
        total_bytes: 128 * 1024 * 1024,
        max_queries: crate::catalog::reads::capture::object_list::MAX_QUERIES,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 15_000,
        ..CollectionBudget::upper_limits()
    })
}

pub(crate) fn memory_failure(caller: &CollectionBudget) -> CollectionBudget {
    const OBSERVATION_CLOCKS: u32 = 2;
    crate::scan::areas::memory_failures::bounded_budget(caller, OBSERVATION_CLOCKS)
}

pub(super) fn process_cpu(caller: &CollectionBudget) -> CollectionBudget {
    ProcessorRead::ProcessCpu.budget(caller)
}
pub(super) fn numa_nodes(caller: &CollectionBudget) -> CollectionBudget {
    ProcessorRead::NumaNodes.budget(caller)
}
pub(super) fn suspect_pages(caller: &CollectionBudget) -> CollectionBudget {
    LocalPoint::SuspectPages.budget(caller)
}
