use super::*;

#[test]
fn independent_caller_limits_are_intersected_without_automatic_cost_or_default_admission() {
    let upper = crate::local_point::database_counter_budget(&CollectionBudget::upper_limits());
    assert_eq!(upper.max_queries, 12);
    assert_eq!(upper.max_snapshot_rows, 1);
    assert_eq!(upper.page_rows, 1);
    assert_eq!(upper.statement_timeout_ms, 1000);
    assert_eq!(upper.total_timeout_ms, 5000);
    let lower = CollectionBudget {
        max_queries: 4,
        page_bytes: 1024,
        total_bytes: 2048,
        statement_timeout_ms: 20,
        total_timeout_ms: 40,
        ..upper
    };
    assert_eq!(crate::local_point::database_counter_budget(&lower), lower);
}
