//! Live session budgets for scan and interactive reads. Scheduled captures intersect their own
//! approved limits separately before opening a session.
use culprit_mssql_knowledge::activity::reads::held::{IdentityDetail, ReadOptions};
use culprit_mssql_knowledge::{resources::reads::history::MAX_RETAINED_SAMPLES, scan::application_budget};
use culprit_protocol::CollectionBudget;

const QUERY_STORE_TIMEOUT_MS: u32 = 120_000;
const OPERATIONS_TIMEOUT_MS: u32 = 120_000;
const SNAPSHOT_RESOURCE_TIMEOUT_MS: u32 = 10_000;
const RESOURCE_COUNTER_STATEMENT_TIMEOUT_MS: u32 = 3_000;
const RESOURCE_COUNTER_TOTAL_TIMEOUT_MS: u32 = 10_000;

pub(super) fn query_store_budget() -> CollectionBudget {
    CollectionBudget { total_timeout_ms: QUERY_STORE_TIMEOUT_MS, ..application_budget() }
}

pub(super) fn operations_budget() -> CollectionBudget {
    CollectionBudget { total_timeout_ms: OPERATIONS_TIMEOUT_MS, ..application_budget() }
}

pub(super) fn resource_counter_budget() -> CollectionBudget {
    use culprit_mssql_knowledge::scan::areas::resource_counters::{MAX_QUERIES, MAX_ROWS_PER_SOURCE};

    CollectionBudget {
        max_queries: MAX_QUERIES,
        max_snapshot_rows: MAX_ROWS_PER_SOURCE as u32,
        page_rows: MAX_ROWS_PER_SOURCE as u32,
        statement_timeout_ms: RESOURCE_COUNTER_STATEMENT_TIMEOUT_MS,
        total_timeout_ms: RESOURCE_COUNTER_TOTAL_TIMEOUT_MS,
        ..CollectionBudget::default()
    }
}

pub(super) fn resource_history_budget() -> CollectionBudget {
    CollectionBudget {
        max_queries: 1,
        max_snapshot_rows: MAX_RETAINED_SAMPLES,
        total_timeout_ms: SNAPSHOT_RESOURCE_TIMEOUT_MS,
        ..CollectionBudget::default()
    }
}

const LIVE_ACTIVITY_ROWS: u32 = 10_000;
const LIVE_ACTIVITY_PAGE_BYTES: u32 = 8 * 1024 * 1024;
/// Nobody waits longer than `OBSERVE_TIMEOUT` for a view, and then all of it is lost. So its own reads end before that,
/// and a late answer about the SQL or the locks costs only itself.
const LIVE_STATEMENT_TIMEOUT_MS: u32 = 7_000;
const LIVE_LOCKS_TIMEOUT_MS: u32 = 2_000;
/// One sets up the session, three check the server before and three after the sessions, and SQL that somebody is changing
/// is asked for twice.
const LIVE_ACTION_QUERIES: u32 = 10;

pub(super) fn activity_options(qualify_actions: bool) -> ReadOptions {
    let mut budget = CollectionBudget {
        max_snapshot_rows: LIVE_ACTIVITY_ROWS,
        page_bytes: LIVE_ACTIVITY_PAGE_BYTES,
        statement_timeout_ms: LIVE_STATEMENT_TIMEOUT_MS,
        total_timeout_ms: LIVE_STATEMENT_TIMEOUT_MS,
        ..CollectionBudget::default()
    };
    if qualify_actions {
        budget.max_queries = LIVE_ACTION_QUERIES;
    }
    ReadOptions { budget, identity: IdentityDetail::Endpoint }
}

/// For the names of the locks that the sessions of a view wait for.
pub(super) fn live_locks_budget() -> CollectionBudget {
    CollectionBudget {
        statement_timeout_ms: LIVE_LOCKS_TIMEOUT_MS,
        total_timeout_ms: LIVE_LOCKS_TIMEOUT_MS,
        ..culprit_mssql_knowledge::scan::application_budget()
    }
}

const ACTION_QUERIES: u32 = 8;
const ACTION_BYTES: u32 = 128 * 1024;
const ACTION_STATEMENT_TIMEOUT_MS: u32 = 2_000;
const ACTION_TOTAL_TIMEOUT_MS: u32 = 10_000;

/// An administrative operation can only use the original short-lived session.
pub(super) fn action_budget() -> culprit_model::Result<CollectionBudget> {
    let budget = CollectionBudget {
        max_queries: ACTION_QUERIES,
        page_bytes: ACTION_BYTES,
        total_bytes: ACTION_BYTES,
        statement_timeout_ms: ACTION_STATEMENT_TIMEOUT_MS,
        total_timeout_ms: ACTION_TOTAL_TIMEOUT_MS,
        ..Default::default()
    };
    budget.validate()?;
    Ok(budget)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualifying_activity_uses_its_own_query_limit_and_preserves_the_read_envelope() {
        let plain = activity_options(false);
        let qualified = activity_options(true);
        assert!(matches!(plain.identity, IdentityDetail::Endpoint));
        assert!(matches!(qualified.identity, IdentityDetail::Endpoint));
        plain.budget.validate().unwrap();
        qualified.budget.validate().unwrap();
        assert_eq!(plain.budget.max_queries, CollectionBudget::default().max_queries);
        assert_eq!(qualified.budget, CollectionBudget { max_queries: 10, ..plain.budget });
    }

    #[test]
    fn a_view_ends_while_somebody_still_waits_for_it() {
        let (sessions, locks) = (activity_options(true).budget, live_locks_budget());
        locks.validate().unwrap();
        for budget in [&sessions, &locks] {
            assert_eq!(budget.statement_timeout_ms, budget.total_timeout_ms);
        }
        let asked = std::time::Duration::from_millis((sessions.total_timeout_ms + locks.total_timeout_ms).into());
        assert!(
            asked < culprit_model::limits::OBSERVE_TIMEOUT,
            "some time is left for a stop, and for the new session"
        );
    }

    #[test]
    fn administrative_confirmation_has_one_bounded_session() {
        let budget = action_budget().unwrap();
        assert_eq!((budget.max_queries, budget.statement_timeout_ms, budget.total_timeout_ms), (8, 2_000, 10_000));
        assert_eq!(budget.total_bytes, 128 * 1024);
        assert_eq!(budget.page_bytes, budget.total_bytes);
    }
}
