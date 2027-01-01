use super::focus_fixture::*;
use culprit_core::telemetry::*;
use culprit_model::Counter;
use culprit_model::error::Result;
use culprit_model::{
    error_detail::CollectionStop,
    identity::{FocusedRequestBinding, FocusedRequestMembership},
};
use culprit_protocol::CollectionBudget;
use culprit_yugabyte_knowledge::{
    maintenance_progress::YsqlIndexBuildProgress,
    reads::{Listed as _, progress::MaintenanceProgress},
};
use culprit_yugabyte_provider::native_test_support::{capture_progress, index_work};

async fn capture(io: &mut Reader, focus: &ActivityRequestFocus) -> Result<MaintenanceProgressSnapshot> {
    let read = capture_progress(
        io,
        "fixture.invalid",
        9,
        focus.request_origin(),
        &MaintenanceProgress::DECLARED.bounded(&CollectionBudget::default()),
    )
    .await?;
    crate::yugabyte::captures::bind_yugabyte_progress_snapshot(read, focus)
}

#[tokio::test]
async fn local_ysql_progress_retains_exact_backfill_work_and_unknown_original_scope_in_seven_native_phases() {
    let mut io = scripted_reader();
    let point = capture(&mut io, &original_focus()).await.unwrap();
    assert_eq!(io.calls.len(), 7);
    assert_eq!(io.calls.iter().filter(|sql| sql.contains("FROM pg_catalog.pg_stat_progress_create_index")).count(), 1);
    assert!(!io.calls[3].contains("gv$"));
    assert!(!io.calls[3].contains("blocks_done"));
    assert_eq!(point.result.binding, FocusedRequestBinding::UnverifiedOriginalScope);
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Yugabyte(
        culprit_yugabyte_knowledge::evidence::YugabyteFact::MaintenanceProgress(obs),
    )) = &point.observations[0].body
    else {
        panic!()
    };
    let progress = &obs.progress;
    assert_eq!(progress.tuples_done, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(progress.tuples_total_estimate, Some(Counter::new(42)));
    assert!(point.is_valid(), "native estimate may be lower than work already observed");
}

#[tokio::test]
async fn exact_original_local_member_and_generation_can_match_but_remote_activity_never_borrows_local_epoch() {
    let mut io = scripted_reader();
    let captured = capture(&mut io, &original_focus()).await.unwrap();
    let mut source = original_source();
    source.partition = captured.context.partition.clone();
    let SourceObservation::Activity { snapshot: frame, .. } = &mut source.observation else { panic!() };
    frame.epoch = captured.context.partition.native_epoch().map(str::to_owned);
    let focus = focus_from(&source, original_focus().original);
    let mut io = scripted_reader();
    assert_eq!(capture(&mut io, &focus).await.unwrap().result.binding, FocusedRequestBinding::Matched);
    let mut io = scripted_reader();
    io.replies[0] = Ok(vec![identity("2026-11-14T00:00:00Z", "1123456789abcdef0123456789abcdef", "99")]);
    assert_eq!(
        CollectionStop::from_error(&capture(&mut io, &original_focus()).await.unwrap_err()),
        CollectionStop::SourceUnavailable
    );
    assert_eq!(io.calls.len(), 2);
    assert!(!io.calls.iter().any(|sql| sql.contains("pg_stat_progress")));
}

#[tokio::test]
async fn switched_request_backend_node_process_or_control_connection_never_publish_stale_progress() {
    const STARTED: &str = "2026-11-14T00:00:00Z";
    for change in ["request", "backend", "node", "process", "connection", "cancel", "timeout", "budget"] {
        let mut io = scripted_reader();
        match change {
            "request" => io.replies[4] = Ok(vec![actor(BACKEND, "2026-11-15T09:00:01Z")]),
            "backend" => io.replies[4] = Ok(vec![actor("2026-11-15T08:00:01.000000Z", REQUEST)]),
            "node" => io.replies[5] = Ok(vec![identity(STARTED, "1123456789abcdef0123456789abcdef", "99")]),
            "process" => io.replies[5] = Ok(vec![identity("2026-11-14T00:00:01Z", NODE, "99")]),
            "connection" => io.replies[5] = Ok(vec![identity(STARTED, NODE, "100")]),
            "cancel" => io.replies[3] = Err(CollectionStop::Cancelled.error()),
            "timeout" => io.replies[3] = Err(CollectionStop::TimedOut.error()),
            _ => io.replies[3] = Err(CollectionStop::QueryLimit.error()),
        }
        assert!(capture(&mut io, &original_focus()).await.is_err(), "{change}");
        assert!(io.calls.len() <= 7);
    }
}

#[tokio::test]
async fn progress_permission_and_native_nulls_remain_unknown_not_completed_or_zero() {
    let mut io = scripted_reader();
    io.replies[3] =
        Err(culprit_model::error::Error::new(culprit_model::error::ErrorCode::PermissionDenied, "fixture denied"));
    let snapshot = capture(&mut io, &original_focus()).await.unwrap();
    assert_eq!(snapshot.result.membership, FocusedRequestMembership::Unavailable);
    assert_eq!(snapshot.coverage.state, culprit_model::coverage::SourceState::Unavailable);
    let native = row(&[("tuples_done", None), ("tuples_total", None)]);
    assert_eq!(index_work(&native).unwrap(), YsqlIndexBuildProgress::default());
    assert!(index_work(&row(&[("tuples_done", Some("0"))])).is_err());
    assert!(index_work(&row(&[("tuples_done", Some("-1")), ("tuples_total", None)])).is_err());
}

#[tokio::test]
async fn changed_or_missing_original_skips_native_progress_without_an_outcome_verdict() {
    for missing in [false, true] {
        let mut io = scripted_reader();
        io.replies.remove(3);
        let actor = if missing {
            row(&[("observed_at", Some(AT)), ("pid", None)])
        } else {
            actor(BACKEND, "2026-11-15T09:00:01Z")
        };
        io.replies[2] = Ok(vec![actor.clone()]);
        io.replies[3] = Ok(vec![actor]);
        let snapshot = capture(&mut io, &original_focus()).await.unwrap();
        assert_eq!(snapshot.result.membership, FocusedRequestMembership::NotObserved);
        assert!(snapshot.observations.is_empty());
        assert!(!io.calls.iter().any(|sql| sql.contains("pg_stat_progress_create_index")));
    }
}
