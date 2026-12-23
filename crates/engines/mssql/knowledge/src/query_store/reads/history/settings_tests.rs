use super::*;

#[test]
fn settings_limits_intersect_every_independent_caller_bound() {
    let upper = crate::catalog::settings::bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(upper.max_queries, 18);
    assert_eq!(upper.max_snapshot_rows, 512);
    assert_eq!(upper.page_rows, 64);
    assert_eq!(upper.statement_timeout_ms, 1000);
    assert_eq!(upper.total_timeout_ms, 15000);
    let requested = CollectionBudget {
        max_queries: 7,
        max_snapshot_rows: 4,
        page_rows: 1,
        page_bytes: 1024,
        total_bytes: 2048,
        max_pages: 3,
        statement_timeout_ms: 20,
        total_timeout_ms: 40,
        ..Default::default()
    };
    assert_eq!(crate::catalog::settings::bounded_budget(&requested), requested);
}
