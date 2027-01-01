//! Native budgets used both to advertise a recipe and to bound the actual reader.
use culprit_protocol::CollectionBudget;

pub(crate) fn query_tuning(requested: &CollectionBudget) -> CollectionBudget {
    // Boxed: profile1 + original/final authority3+3 + clocks2 + layout1 + replicas1 + four native families4
    // + five existing optional-read pressure admissions5. Azure needs 16.
    const MAX_READER_QUERIES: u32 = 20;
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

const CATALOG_READER_QUERIES: u32 = 12;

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

/// A row has more than 50 counters, and they are read every five minutes.
pub(crate) fn index_operations(requested: &CollectionBudget) -> CollectionBudget {
    let list = catalog_list(requested);
    CollectionBudget {
        max_snapshot_rows: list.max_snapshot_rows.min(10_000),
        total_bytes: list.total_bytes.min(32 * 1024 * 1024),
        ..list
    }
}

pub(crate) fn memory_failure(caller: &CollectionBudget) -> CollectionBudget {
    const OBSERVATION_CLOCKS: u32 = 2;
    crate::scan::areas::memory_failures::bounded_budget(caller, OBSERVATION_CLOCKS)
}

#[cfg(test)]
mod tests;
