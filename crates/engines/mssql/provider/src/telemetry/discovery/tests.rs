use super::*;
use crate::resources::test_support::FakeRead;
use culprit_mssql_knowledge::query_store::reads::history::fixture::authority;
use culprit_mssql_knowledge::query_store::reads::history::fixture::{replies, request};
use culprit_protocol::CollectionBudget;
#[tokio::test]
async fn discovery_binds_the_original_database_and_never_issues_sql_after_retirement() {
    use crate::telemetry::history_tests::{description_rows, history_reader};
    use culprit_protocol::SourceShutdown;
    use culprit_read::NativeHistoryCapture;
    let host = "fixture.invalid";
    let mut history =
        history_reader(FakeRead::new(description_rows()), CollectionBudget::default(), host.into(), 1433).unwrap();
    let owner = history.observe().await.unwrap().owner;
    assert_eq!(history.close().await, SourceShutdown::Quiescent);
    for active in [true, false] {
        let approval = crate::telemetry::scripted_profile::builtin(
            owner.target.clone(),
            owner.partition.clone(),
            owner.database_writable,
            move || active,
        );
        let mut reader = replies(5, vec![], "2026-11-10T08:01:00Z", authority(5))
            .with_generation(1)
            .with_binding(approval.guard().clone());
        let result = read(&mut reader, host, 1433, &request()).await;
        if active {
            assert!(result.unwrap().intervals.is_empty());
            assert_eq!(approval.guard().checked_binding().unwrap().target, owner.target);
        } else {
            assert!(result.is_err());
            assert!(reader.calls.is_empty());
        }
    }
}
