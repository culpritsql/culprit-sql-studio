use super::*;

use culprit_model::SourceState;

#[tokio::test]
async fn unrequested_task_space_never_connects_or_runs_native_sql() {
    let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
    let (snapshot, coverage) =
        collect(&crate::collect::Scan(&crate::test_support::scan_provider(pool, "unused.invalid", 1433)), false).await;
    assert!(snapshot.is_none());
    assert_eq!(coverage.outcomes()[0].state, SourceState::NotApplicable);
}
