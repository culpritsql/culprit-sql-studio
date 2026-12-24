use culprit_protocol::CollectionBudget;

#[test]
fn native_frame_role_is_observed_once_and_does_not_change_the_existing_scan_sql() {
    let budget = CollectionBudget::default();
    let cached = crate::plan_cache::reads::cached_definitions::Limits::from_budget(&budget).unwrap();
    let retained = crate::plan_cache::reads::retained_definitions::Layout {
        maximum_bytes: 64 * 1024,
        maximum_statement_bytes: crate::plan_cache::reads::actual::retained::MAX_STATEMENT_BYTES,
        database_setting: Some(true),
    };
    let runtime = crate::plan_cache::reads::cached_runtime::Layout::default();
    for (scan, frame) in [
        (
            crate::plan_cache::reads::cached_runtime::select_sql(&runtime),
            crate::plan_cache::reads::cached_runtime::acquisition_sql(&runtime),
        ),
        (
            crate::plan_cache::reads::cached_definitions::select_sql(&cached),
            crate::plan_cache::reads::cached_definitions::acquisition_sql(&cached),
        ),
        (
            crate::plan_cache::reads::retained_definitions::retained_definitions_fixture::select_sql(&retained),
            crate::plan_cache::reads::retained_definitions::acquisition_sql_for(&retained, false),
        ),
    ] {
        assert!(!scan.contains("@culprit_cache_updateability"));
        assert!(!scan.contains("N'Updateability'"));
        assert!(frame.starts_with("DECLARE /* culprit */ @culprit_cache_updateability"));
        assert_eq!(frame.matches("DATABASEPROPERTYEX(DB_NAME(),N'Updateability')").count(), 1);
        assert_eq!(frame.matches("@culprit_cache_updateability AS updateability").count(), 1);
        assert!(frame.contains(crate::plan_cache::reads::cached_statements::DATABASE_PREDICATE));
    }
}
