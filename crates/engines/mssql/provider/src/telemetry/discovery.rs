//! Each background Query Store operation owns one bounded native connection.
use crate::{conn::Pool, read::ReadSession};
use culprit_model::Result;
use culprit_mssql_knowledge::query_store::reads::history::discovery::read;
use culprit_protocol::collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest};
use std::sync::Arc;
pub(crate) async fn discover(
    pool: Arc<Pool>,
    host: &str,
    port: u16,
    request: &IntervalDiscoveryRequest,
    profile: Option<culprit_read::NativeProfileGuard>,
) -> Result<IntervalDiscoveryPage> {
    let mut reader = ReadSession::collection_with_profile(pool, request.budget.clone(), profile)?;
    let result = read(&mut reader, host, port, request).await;
    reader.finish(result).await
}

pub(crate) async fn read_bodies(
    pool: Arc<Pool>,
    host: &str,
    port: u16,
    request: &culprit_protocol::query_definitions::hydration::BodyRequest,
    profile: Option<culprit_read::NativeProfileGuard>,
) -> Result<culprit_protocol::query_definitions::hydration::BodyBatch> {
    let mut reader = ReadSession::collection_with_profile(pool, request.budget.clone(), profile)?;
    let result =
        culprit_mssql_knowledge::query_store::reads::history::read_bodies(&mut reader, host, port, request).await;
    let reads = reader.finish(result).await?;
    let mut cost = culprit_protocol::read_metrics::ReadCost { statements: reader.queries(), ..Default::default() };
    if let Some(metrics) = reader.source_metrics() {
        cost.bytes = metrics.client.charged_bytes();
        if let Some(work) = metrics.session {
            work.charge(&request.owner, &mut cost);
        }
    }
    Ok(culprit_protocol::query_definitions::hydration::BodyBatch { reads, cost })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::test_support::{FakeRead, replace};
    use crate::telemetry::history_tests::{authority, native_platform, pressure};
    use crate::value::{Rec, Val};
    use culprit_mssql_knowledge::query_store::reads::history::fixture::options;
    use culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row;
    use culprit_protocol::CollectionBudget;
    use culprit_protocol::{CollectionStop, SourcePartition};
    fn request() -> IntervalDiscoveryRequest {
        IntervalDiscoveryRequest {
            from: "2026-11-10T06:30:00Z".into(),
            until: "2026-11-10T08:00:00Z".into(),
            cursor: None,
            limit: 1,
            budget: CollectionBudget::default(),
        }
    }
    fn interval(id: i64, from: &str, until: &str) -> Rec {
        Rec::of(&[("id", Val::Int(id)), ("starts", Val::Text(from.into())), ("ends", Val::Text(until.into()))])
    }
    fn replies(edition: i64, rows: Vec<Rec>, observed_at: &str, final_authority: Rec) -> FakeRead {
        let mut replies = vec![Ok(vec![native_platform(edition)])];
        if edition != 5 {
            replies.push(Ok(vec![crate::instance::test_support::epoch(100)]));
        }
        replies.extend([
            Ok(vec![authority(edition)]),
            Ok(vec![if edition == 5 { pressure() } else { instance_pressure_row() }]),
            Ok(vec![options(edition, true)]),
            Ok(vec![Rec::of(&[("observed_at", Val::Text(observed_at.into())), ("metadata_from", Val::Null)])]),
            Ok(rows),
        ]);
        if edition != 5 {
            replies.extend([Ok(vec![native_platform(edition)]), Ok(vec![crate::instance::test_support::epoch(100)])]);
        }
        replies.push(Ok(vec![final_authority]));
        FakeRead::new(replies)
    }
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

    #[tokio::test]
    async fn discovery_pages_preserve_native_boundaries_and_one_fixed_closed_horizon() {
        for edition in [5, 3, 8] {
            let mut request = request();
            let first = interval(17, "2026-11-10T06:00:00.1234567Z", "2026-11-10T07:00:00.1234567Z");
            let second = interval(18, "2026-11-10T07:00:00.1234567Z", "2026-11-10T08:00:00Z");
            let mut reader = replies(edition, vec![first, second.clone()], "2026-11-10T08:01:00Z", authority(edition));
            let page = read(&mut reader, "fixture.invalid", 1433, &request).await.unwrap();
            assert_eq!(page.intervals.len(), 1);
            assert_eq!(page.intervals[0].from, "2026-11-10T06:00:00.123456700Z");
            assert_eq!(page.metadata_from, None, "interval metadata never invents a retained-data horizon");
            assert_eq!(page.database.incarnation.is_some(), edition == 5);
            assert_eq!(page.partition, SourcePartition::Target);
            assert_eq!(reader.calls.len(), if edition == 5 { 7 } else { 10 });
            request.cursor = page.next_cursor.clone();
            assert!(request.cursor.is_some());
            let mut reader = replies(edition, vec![second], "2026-11-10T08:10:00Z", authority(edition));
            let next = read(&mut reader, "fixture.invalid", 1433, &request).await.unwrap();
            assert_eq!(next.observed_at, page.observed_at);
            assert_eq!(next.intervals[0].native_id, "18");
            assert!(next.next_cursor.is_none());
            assert!(reader.calls[if edition == 5 { 5 } else { 6 }].sql.contains("runtime_stats_interval_id>@P6"));
        }
    }
    #[tokio::test]
    async fn pressure_and_unknown_pressure_stop_discovery_before_history_reads() {
        for (cpu, reason) in
            [(Val::Float(80.0), CollectionStop::Pressure), (Val::Null, CollectionStop::PressureUnavailable)]
        {
            let mut reader = FakeRead::new(vec![
                Ok(vec![native_platform(5)]),
                Ok(vec![authority(5)]),
                Ok(vec![replace(&pressure(), &[("avg_cpu_percent", cpu)])]),
            ]);
            assert_eq!(
                CollectionStop::from_error(
                    &read(&mut reader, "fixture.invalid", 1433, &request()).await.err().unwrap()
                ),
                reason
            );
            assert_eq!(reader.calls.len(), 3);
        }
    }
    #[tokio::test]
    async fn a_changed_native_owner_or_repeated_interval_cannot_complete_discovery() {
        for edition in [5, 3, 8] {
            let field = if edition == 5 { "physical_incarnation" } else { "recovery_fork_guid" };
            let mut reader = replies(
                edition,
                vec![],
                "2026-11-10T08:01:00Z",
                replace(&authority(edition), &[(field, Val::Text("changed-native-key".into()))]),
            );
            assert_eq!(
                CollectionStop::from_error(
                    &read(&mut reader, "fixture.invalid", 1433, &request()).await.err().unwrap()
                ),
                CollectionStop::SourceChanged
            );
            let row = interval(17, "2026-11-10T06:00:00Z", "2026-11-10T07:00:00Z");
            let mut reader = replies(edition, vec![row.clone(), row], "2026-11-10T08:01:00Z", authority(edition));
            assert!(read(&mut reader, "fixture.invalid", 1433, &request()).await.is_err());
        }
    }
}
