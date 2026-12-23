use culprit_model::SignalScope;
use culprit_model::resources::SignalStatus;

use super::*;
mod lifetimes;
mod wait_counters;

#[test]
fn only_a_readable_scope_can_start_a_wait_sample() {
    use culprit_mssql_knowledge::resources::scan_pressure::sample::admit;
    for (edition, scope) in [(3, WaitScope::Server), (5, WaitScope::Database)] {
        let mut probe = crate::probe::tests::probe(edition, false);
        let (observed, budget) = admit(&probe, 60).unwrap();
        assert!(observed == scope);
        assert_eq!(budget.total_timeout_ms, 120_000);
        assert_eq!(admit(&probe, u32::MAX).unwrap().1.total_timeout_ms, 900_000);
        probe.can_view_database_state = None;
        let denial = admit(&probe, 60).err().unwrap();
        assert_eq!(denial.code, culprit_model::ErrorCode::PermissionDenied);
        assert_eq!(denial.hint, Some(probe.grant_hint()));
    }
}

#[tokio::test]
async fn a_failed_counter_read_stops_sampling_without_waiting_or_sending_more_queries() {
    use crate::{read::ReadError, resources::test_support::FakeRead};
    use culprit_protocol::CollectionStop;
    for reason in [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
        let mut reader = FakeRead::new(vec![
            Ok(vec![culprit_mssql_knowledge::activity::reads::waits::fixture::row("WRITELOG", 10)]),
            Err(ReadError::Stopped(reason)),
        ]);
        let result = tokio::time::timeout(Duration::from_millis(50), sample(&mut reader, WaitScope::Database, 60))
            .await
            .unwrap();
        assert_eq!(CollectionStop::from_error(&result.err().unwrap()), reason);
        assert_eq!(reader.calls.len(), 2);
    }
}
#[tokio::test]
async fn a_failed_second_counter_read_cannot_publish_a_complete_wait_sample() {
    use crate::{read::ReadError, resources::test_support::FakeRead};
    use culprit_protocol::CollectionStop;
    let mut reader = FakeRead::new(vec![
        Ok(vec![culprit_mssql_knowledge::activity::reads::waits::fixture::row("WRITELOG", 10)]),
        Ok(vec![culprit_mssql_knowledge::resources::reads::performance::fixture::performance_row()]),
        Ok(vec![culprit_mssql_knowledge::activity::reads::waits::fixture::row("WRITELOG", 20)]),
        Err(ReadError::Stopped(CollectionStop::TimedOut)),
    ]);
    let error = sample(&mut reader, WaitScope::Database, 0).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    assert_eq!(reader.calls.len(), 4);
}
