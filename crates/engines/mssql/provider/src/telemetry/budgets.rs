//! SQL Server native acquisition allowances used by the installed recipe catalog.
pub use super::activity::bounded_budget as activity;
pub use super::blocking::bounded_budget as blocking;
pub use super::cleanup::bounded_budget as cleanup;
pub use super::columnstore_rowgroups::bounded_budget as columnstore_rowgroups;
pub use super::current_execution_profile::bounded_budget as current_execution_profile;
pub use super::current_request_work::bounded_budget as current_request_work;
pub use super::events::database_budget as database_deadlocks;
pub use super::events::shared_budget as shared_deadlocks;
pub use super::hyperscale_log_components::bounded_budget as hyperscale_log_components;
pub use super::readable_secondary_recovery::bounded_budget as readable_secondary_recovery;
pub use super::replication::bounded_budget as replication;
pub use super::state::operational_budget as operational;
pub use super::streamed::catalog::read_budget as catalog;
pub use super::table_memory::bounded_budget as table_memory;
pub use culprit_mssql_knowledge::local_point::database_counter_budget as local_point;
pub use culprit_mssql_knowledge::plan_cache::reads::capture::retained_definitions::bounded_budget as retained_definitions;

use culprit_mssql_knowledge::capture_recipes::{CaptureLimit, NativeRecipe, limits};
use culprit_protocol::CollectionBudget;

/// Bind the advertised native limits to the cost of the installed driver.
pub fn declared_budget(recipe: &NativeRecipe) -> CollectionBudget {
    bind(recipe.limit, &CollectionBudget::upper_limits())
}

pub(crate) fn bind(limit: CaptureLimit, caller: &CollectionBudget) -> CollectionBudget {
    match limit {
        CaptureLimit::Source(bound) => crate::read::ReadSession::budget_including_setup(caller, bound(caller)),
        CaptureLimit::Inclusive(bound) => bound(caller),
    }
}

/// An approval names the exact limits it was given for. A read that nobody approved may ask for more and gets the native
/// cap.
pub(crate) fn approved(
    has_approval: bool,
    requested: &CollectionBudget,
    bounded: CollectionBudget,
) -> culprit_model::Result<CollectionBudget> {
    if has_approval && bounded != *requested {
        return Err(culprit_protocol::CollectionStop::SourceChanged.error());
    }
    Ok(bounded)
}

/// What a declared recipe may spend for this caller.
#[cfg(any(test, feature = "native-test-support"))]
pub fn bounded(id: &str, caller: &CollectionBudget) -> CollectionBudget {
    let read = culprit_mssql_knowledge::capture_recipes::DECLARED.iter().find(|read| read.id == id).unwrap();
    bind(read.limit, caller)
}

pub fn process_cpu(caller: &CollectionBudget) -> CollectionBudget {
    bind(limits::PROCESS_CPU, caller)
}
/// Reserve the same session SET charge as the reader before allocating a source query.
pub fn after_setup(
    budget: culprit_protocol::CollectionBudget,
) -> culprit_model::Result<culprit_protocol::CollectionBudget> {
    crate::read::ReadSession::budget_after_setup(budget)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read::ReadSession;
    use culprit_mssql_knowledge::capture_recipes as native;
    use culprit_protocol::CollectionStop;

    #[test]
    fn an_approval_holds_only_for_the_limits_it_names() {
        let cap = CollectionBudget { max_queries: 4, ..CollectionBudget::upper_limits() };
        let wider = CollectionBudget { max_queries: 5, ..cap.clone() };
        assert_eq!(approved(true, &cap, cap.clone()).unwrap(), cap);
        assert_eq!(approved(false, &wider, cap.clone()).unwrap(), cap);
        let refused = approved(true, &wider, cap).unwrap_err();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged);
    }

    #[test]
    fn native_and_inclusive_limits_charge_only_the_installed_session_setup() {
        let upper = CollectionBudget::upper_limits();
        for (recipe, expected_native_queries) in [
            (native::SYSTEM_HEALTH_DEADLOCKS, 8),
            (native::DEADLOCK_HISTORY, 12),
            (native::TABLES, 12),
            (native::INDEXES, 30),
            (native::COLUMNS, 30),
            (native::STATISTICS, 30),
            (native::TUNING, 19),
            (native::HYPERSCALE_LOG_COMPONENTS, 10),
            (native::POOL_OPERATIONAL, 21),
        ] {
            let advertised = declared_budget(&recipe);
            assert_eq!(
                advertised.max_queries,
                expected_native_queries + ReadSession::SESSION_SETUP_QUERIES,
                "{}",
                recipe.id
            );
            assert_eq!(after_setup(advertised).unwrap().max_queries, expected_native_queries, "{}", recipe.id);
            let caller = CollectionBudget { max_queries: 1, ..upper.clone() };
            assert_eq!(bind(recipe.limit, &caller).max_queries, 1);
            assert!(after_setup(bind(recipe.limit, &caller)).is_err());
        }
        let source = &culprit_mssql_knowledge::suspect_pages::READ.recipe;
        assert_eq!(declared_budget(&native::SUSPECT_PAGES), source.budget);
        let history = declared_budget(&native::QUERY_HISTORY);
        assert_eq!(history.max_queries, 128);
        assert_eq!(history.statement_timeout_ms, 1_500);
        assert_eq!(history.total_timeout_ms, 15_000);
        assert_eq!(history.page_bytes, 8 * 1024 * 1024);
        let tighter = CollectionBudget { total_timeout_ms: 10_000, page_bytes: 1024 * 1024, ..history.clone() };
        assert_eq!(bind(native::QUERY_HISTORY.limit, &tighter), tighter);
        assert_eq!(history.total_bytes, 64 * 1024 * 1024);
        assert_eq!(bind(native::QUERY_HISTORY.limit, &history), history);
    }
}
