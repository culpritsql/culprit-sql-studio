//! SQL Server native acquisition allowances used by the installed recipe catalog.
use culprit_mssql_knowledge::capture_recipes::{CaptureLimit, CaptureRead};
use culprit_protocol::CollectionBudget;

/// Bind the advertised native limits to the cost of the installed driver.
pub fn declared_budget(recipe: &CaptureRead) -> CollectionBudget {
    of(recipe, &CollectionBudget::upper_limits())
}

/// What a declared read may take for this caller. The collector starts a read with an approval by itself.
pub(crate) fn of(read: &CaptureRead, caller: &CollectionBudget) -> CollectionBudget {
    let is_list = matches!(read.limit, CaptureLimit::List(_));
    if (read.builtin_safety || read.measured_profile) && !is_list {
        bind(read.limit, &caller.intersection(&CollectionBudget::ordinary_read()))
    } else {
        bind(read.limit, caller)
    }
}

pub(crate) fn bind(limit: CaptureLimit, caller: &CollectionBudget) -> CollectionBudget {
    match limit {
        CaptureLimit::Source(bound) | CaptureLimit::List(bound) => {
            crate::read::ReadSession::budget_including_setup(caller, bound(caller))
        }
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
    of(read, caller)
}

#[cfg(any(test, feature = "native-test-support"))]
pub fn catalog(
    read: culprit_mssql_knowledge::catalog::capture::CatalogRead,
    caller: &CollectionBudget,
) -> CollectionBudget {
    use culprit_mssql_knowledge::capture_recipes::{DECLARED, Reader};
    let row = DECLARED.iter().find(|row| matches!(row.reader(), Reader::Catalog(kind) if kind == read)).unwrap();
    of(row, caller)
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
        let declared = |id| native::DECLARED.iter().find(|read| read.id == id).unwrap();
        for (recipe, expected_native_queries) in [
            (declared("mssql.system-health-deadlocks"), 8),
            (declared("mssql.deadlock-history"), 12),
            (declared("mssql.tables"), 231),
            (declared("mssql.indexes"), 231),
            (declared("mssql.columns"), 231),
            (declared("mssql.statistics"), 231),
            (declared("mssql.tuning"), 19),
            (declared("mssql.hyperscale-log-components"), 10),
            (declared("mssql.pool-operational"), 21),
        ] {
            let advertised = declared_budget(recipe);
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
        assert_eq!(bounded(source.id, &upper), source.budget);
        let query_history = declared("mssql.query-history");
        let history = declared_budget(query_history);
        assert_eq!(history.max_queries, 128);
        assert_eq!(history.statement_timeout_ms, 1_500);
        assert_eq!(history.total_timeout_ms, 15_000);
        assert_eq!(history.page_bytes, 8 * 1024 * 1024);
        let tighter = CollectionBudget { total_timeout_ms: 10_000, page_bytes: 1024 * 1024, ..history.clone() };
        assert_eq!(bind(query_history.limit, &tighter), tighter);
        assert_eq!(history.total_bytes, 64 * 1024 * 1024);
        assert_eq!(bind(query_history.limit, &history), history);
    }
}
