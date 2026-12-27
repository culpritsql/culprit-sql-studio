use super::*;
#[test]
fn source_query_is_fixed_database_filtered_and_does_not_guess_documentation_aliases() {
    for components in [components_sql(true), components_sql(false)] {
        assert!(components.contains("TOP (@P1)"));
        assert!(components.contains("sys.dm_hs_database_log_rate(DB_ID())"));
        assert!(components.contains("WHERE database_id=DB_ID()"));
        assert!(!components.contains("(NULL)"));
        assert!(!components.contains("SELECT *"));
    }
    assert!(LAYOUT.contains("c.system_type_id=48"));
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(budget.max_queries, 10 + crate::read::ReadSession::SESSION_SETUP_QUERIES);
    assert_eq!(STANDALONE_QUERY_COUNT, 8);
    assert_eq!(budget.max_snapshot_rows, 1024);
    let strict =
        bounded_budget(&CollectionBudget { max_queries: 3, max_snapshot_rows: 1, ..CollectionBudget::default() });
    assert_eq!(strict.max_queries, 3);
    assert_eq!(strict.max_snapshot_rows, 1);
}
