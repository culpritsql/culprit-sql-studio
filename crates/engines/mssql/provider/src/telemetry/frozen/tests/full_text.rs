//! Who may read full-text populations, and what the read may spend.
use crate::capture_budgets::{after_setup, bounded};
use culprit_mssql_knowledge::catalog::reads::full_text_populations::capture;
use culprit_protocol::{CollectionBudget, CollectionStop};
const EXPECTED_SESSION_SETUP_QUERIES: u32 = 1;
const RECIPE: &str = "mssql.full-text-populations";

fn budget(requested: &CollectionBudget) -> culprit_model::Result<CollectionBudget> {
    after_setup(bounded(RECIPE, requested))
}

#[test]
fn fresh_session_setup_is_reserved_inside_the_clamped_original_caller_query_cap() {
    let upper = CollectionBudget::upper_limits();
    assert_eq!(bounded(RECIPE, &upper).max_queries, capture::MAX_READER_QUERIES + EXPECTED_SESSION_SETUP_QUERIES);
    assert_eq!(
        budget(&upper).unwrap().max_queries + EXPECTED_SESSION_SETUP_QUERIES,
        capture::MAX_READER_QUERIES + EXPECTED_SESSION_SETUP_QUERIES
    );
    for total in [2, 6, 10, 11, 12] {
        let requested = CollectionBudget { max_queries: total, ..CollectionBudget::default() };
        assert_eq!(budget(&requested).unwrap().max_queries + EXPECTED_SESSION_SETUP_QUERIES, total);
    }
    let only_setup = CollectionBudget { max_queries: EXPECTED_SESSION_SETUP_QUERIES, ..CollectionBudget::default() };
    assert_eq!(CollectionStop::from_error(&budget(&only_setup).unwrap_err()), CollectionStop::QueryLimit);
}
