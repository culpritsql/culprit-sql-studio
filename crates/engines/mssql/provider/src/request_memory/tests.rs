use super::*;
use culprit_model::SourceState;
use culprit_mssql_knowledge::scan::areas::request_memory::fixture::state;

#[tokio::test]
async fn default_scan_policy_does_not_open_a_session_or_read_current_grants() {
    let pool = Arc::new(Pool::new(crate::test_support::config(1, "not-a-database", "not-a-password", "culprit"), None));
    let (rows, coverage) = collect(
        &crate::collect::Scan(&crate::test_support::scan_provider(pool, "no-native-request.invalid", 1)),
        false,
    )
    .await;
    assert!(rows.is_none());
    assert_eq!(state(&coverage), SourceState::NotApplicable);
}
