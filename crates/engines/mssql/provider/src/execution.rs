//! Live session budgets for scan and interactive reads. Scheduled captures intersect their own
//! approved limits separately before opening a session.
use culprit_mssql_knowledge::{resources::reads::history::MAX_RETAINED_SAMPLES, scan::application_budget};
use culprit_protocol::CollectionBudget;

const QUERY_STORE_TIMEOUT_MS: u32 = 120_000;
const OPERATIONS_TIMEOUT_MS: u32 = 120_000;
const SNAPSHOT_RESOURCE_TIMEOUT_MS: u32 = 10_000;

pub(super) fn query_store_budget() -> CollectionBudget {
    CollectionBudget { total_timeout_ms: QUERY_STORE_TIMEOUT_MS, ..application_budget() }
}

pub(super) fn operations_budget() -> CollectionBudget {
    CollectionBudget { total_timeout_ms: OPERATIONS_TIMEOUT_MS, ..application_budget() }
}

pub(super) fn resource_history_budget() -> CollectionBudget {
    CollectionBudget {
        max_queries: 1,
        max_snapshot_rows: MAX_RETAINED_SAMPLES,
        total_timeout_ms: SNAPSHOT_RESOURCE_TIMEOUT_MS,
        ..CollectionBudget::default()
    }
}
