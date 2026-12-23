use super::{Scripted, scripted};
use crate::activity::ActivityApproval;
use crate::capture_budgets::bounded;
use crate::resources::test_support::refusal;
use crate::{
    instance::test_support::{epoch, metadata},
    read::{ReadError, ReadResult, ReadSession},
    resources::test_support::{FakeRead, replace, traced::ReadTrace},
    value::{Rec, Val},
};
use culprit_model::{ErrorCode, SourceState};
use culprit_mssql_knowledge::read_sources;
use culprit_mssql_knowledge::{
    local_source::Context,
    operations::reads::cleanup::{CleanupRequest, cleanup_read_context},
};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject, SourcePartition, SourceShutdown};
use std::sync::{Arc, atomic::Ordering};

const RECIPE: &str = "mssql.cleanup";

fn authority() -> Rec {
    culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(3)
}
pub(super) fn replies(adr: bool) -> Vec<ReadResult<Vec<Rec>>> {
    let mut replies = vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority()]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::open_transactions::fixture::row()]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::fixture::row()]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::persistent::fixture::layout(3, 16, 1, 1)]),
        Ok(vec![Rec::of(&[("adr", Val::Int(i64::from(adr)))])]),
    ];
    if adr {
        replies.push(Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::persistent::fixture::row()]));
    }
    replies.extend([
        Ok(vec![Rec::of(&[
            ("observed_at", Val::Text("2020-01-01T06:00:01Z".into())),
            ("metadata_visibility", Val::Int(1)),
        ])]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![replace(&authority(), &[("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))])]),
    ]);
    replies
}
fn azure_platform() -> Rec {
    crate::instance::test_support::azure_metadata()
}
pub(super) fn azure_replies() -> Vec<ReadResult<Vec<Rec>>> {
    azure_replies_from(&culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(5))
}
fn azure_replies_from(primary: &Rec) -> Vec<ReadResult<Vec<Rec>>> {
    let after = replace(primary, &[("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))]);
    vec![
        Ok(vec![azure_platform()]),
        Ok(vec![primary.clone()]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::open_transactions::fixture::row()]),
        Err(refusal(ErrorCode::PermissionDenied, 300)),
        Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::persistent::fixture::layout(5, 12, 1, 1)]),
        Ok(vec![Rec::of(&[("adr", Val::Int(1))])]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::persistent::fixture::row()]),
        Ok(vec![Rec::of(&[
            ("observed_at", Val::Text("2020-01-01T06:00:01Z".into())),
            ("metadata_visibility", Val::Int(1)),
        ])]),
        Ok(vec![after]),
    ]
}

fn capture_from_io(
    mut io: FakeRead,
    caller: &CollectionBudget,
    generation: Option<u64>,
    change_at: Option<u32>,
    approval: Option<ActivityApproval>,
) -> (Scripted<CleanupRequest>, Arc<ReadTrace>) {
    io = match generation {
        Some(generation) => io.with_generation(generation),
        None => io.without_generation(),
    };
    if let Some(at) = change_at {
        io = io.change_generation_at(at);
    }
    let capture = scripted(RECIPE, io, CleanupRequest, &CollectionSubject::Database, caller, approval).unwrap();
    let trace = capture.trace.clone();
    (capture, trace)
}

fn sent(trace: &ReadTrace) -> Vec<String> {
    trace.calls().into_iter().map(|call| call.sql).collect()
}

fn capture(
    replies: Vec<ReadResult<Vec<Rec>>>,
    budget: &CollectionBudget,
) -> (Scripted<CleanupRequest>, Arc<ReadTrace>) {
    capture_from_io(FakeRead::new(replies), budget, Some(1), None, None)
}

#[tokio::test]
async fn original_cleanup_reader_keeps_local_authority_and_exact_adr_off_on_dispatch_totals() {
    let budget = CollectionBudget { page_rows: 1, ..Default::default() };
    for adr in [false, true] {
        let (mut capture, trace) = capture(replies(adr), &budget);
        let frame = capture.observe().await.unwrap();
        assert!(frame.context.has_qualified_local_owner());
        assert_eq!(frame.context.target.database().unwrap().incarnation, None);
        assert_eq!(frame.sources.len(), 3);
        assert_eq!(frame.sources[2].state, if adr { SourceState::Collected } else { SourceState::NotApplicable });
        assert_eq!(frame.observations.len(), if adr { 3 } else { 2 });
        assert!(capture.verify().await.unwrap());
        assert_eq!(capture.query_count(), if adr { 12 } else { 11 });
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
        let sql = sent(&trace);
        assert_eq!(sql.iter().filter(|sql| sql.contains("sys.dm_tran_version_store_space_usage")).count(), 1);
        assert_eq!(sql.iter().filter(|sql| sql.contains("sys.dm_tran_database_transactions")).count(), 1);
        assert!(sql.iter().all(|sql| !sql.contains("sys.dm_user_db_resource_governance")));
    }
}

#[tokio::test]
async fn a_completed_family_error_keeps_independent_facts_and_a_fence_stops_followup_sql() {
    let budget = CollectionBudget::default();
    let mut denied = replies(false);
    denied[3] = Err(refusal(ErrorCode::PermissionDenied, 300));
    let (mut capture, _) = capture(denied, &budget);
    let frame = capture.observe().await.unwrap();
    let horizon =
        frame.sources.iter().find(|source| source.source == read_sources::activity::OPEN_TRANSACTIONS.id).unwrap();
    assert_eq!(horizon.state, SourceState::Unavailable);
    assert_eq!(horizon.error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(frame.observations.len(), 1);
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    for stop in [
        CollectionStop::TimedOut,
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::QueryLimit,
        CollectionStop::ByteLimit,
    ] {
        let mut stopped = replies(false);
        stopped[3] = Err(ReadError::Stopped(stop));
        let mut io = FakeRead::new(stopped);
        let shutdown = if stop == CollectionStop::CancellationUnconfirmed {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        };
        io.shutdown = shutdown;
        let (mut capture, trace) = capture_from_io(io, &budget, Some(1), None, None);
        assert_eq!(CollectionStop::from_error(&capture.observe().await.err().unwrap()), stop);
        assert_eq!(capture.query_count(), 4);
        assert_eq!(sent(&trace).len(), 4);
        assert_eq!(capture.close().await, shutdown);
    }
}

#[tokio::test]
async fn missing_native_owner_or_role_cannot_dispatch_cleanup_inventory() {
    let budget = CollectionBudget::default();
    for (field, value) in
        [("database_guid", Val::Null), ("recovery_fork_guid", Val::Null), ("updateability", Val::Null)]
    {
        let mut rows = replies(false);
        rows[2] = Ok(vec![replace(&authority(), &[(field, value)])]);
        let (mut capture, trace) = capture(rows, &budget);
        assert!(capture.observe().await.is_err(), "{field}");
        assert_eq!(capture.query_count(), 3);
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
        assert_eq!(sent(&trace).len(), 3);
    }
    for generation in [None, Some(0)] {
        let (mut capture, _) = capture_from_io(FakeRead::new(replies(false)), &budget, generation, None, None);
        assert_eq!(
            CollectionStop::from_error(&capture.observe().await.err().unwrap()),
            CollectionStop::SourceUnavailable
        );
        assert_eq!(capture.query_count(), 3);
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn final_database_process_role_and_socket_changes_withhold_completion() {
    let budget = CollectionBudget::default();
    for (field, value) in [
        ("database_guid", Val::Text("replacement".into())),
        ("database_file_guid", Val::Text("replacement".into())),
        ("recovery_fork_guid", Val::Text("replacement".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
    ] {
        let mut rows = replies(false);
        rows[10] = Ok(vec![replace(
            &authority(),
            &[(field, value), ("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))],
        )]);
        let (mut capture, _) = capture(rows, &budget);
        capture.observe().await.unwrap();
        assert!(!capture.verify().await.unwrap(), "{field}");
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
    let (mut changed, _) = capture_from_io(FakeRead::new(replies(false)), &budget, Some(1), Some(9), None);
    changed.observe().await.unwrap();
    assert!(!matches!(changed.verify().await, Ok(true)));
    assert_eq!(changed.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn backwards_native_boundary_and_partial_horizon_keep_their_distinct_meanings() {
    let budget = CollectionBudget::default();
    let mut rows = replies(false);
    rows[7] = Ok(vec![Rec::of(&[
        ("observed_at", Val::Text("2019-01-01T06:00:00Z".into())),
        ("metadata_visibility", Val::Int(1)),
    ])]);
    let (mut capture, _) = capture(rows, &budget);
    assert_eq!(CollectionStop::from_error(&capture.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    let mut rows = replies(false);
    rows[3] = Ok(vec![replace(
        &culprit_mssql_knowledge::operations::reads::open_transactions::fixture::row(),
        &[("confirmed", Val::Int(0)), ("snapshot_isolation", Val::Int(0))],
    )]);
    let (mut capture, _) = self::capture(rows, &budget);
    let frame = capture.observe().await.unwrap();
    assert_eq!(frame.sources[0].state, SourceState::Partial);
    assert_eq!(frame.observations.len(), 2);
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn caller_query_row_and_page_limits_are_not_replaced_by_the_native_envelope() {
    let requested = CollectionBudget {
        page_rows: 1,
        page_bytes: 4096,
        total_bytes: 8192,
        max_pages: 2,
        max_queries: 10,
        max_snapshot_rows: 2,
        statement_timeout_ms: 500,
        total_timeout_ms: 2000,
        ..Default::default()
    };
    assert_eq!(bounded(RECIPE, &requested), requested);
    assert_eq!(
        bounded(RECIPE, &CollectionBudget::upper_limits()).max_queries,
        culprit_mssql_knowledge::operations::reads::cleanup::MAX_READER_QUERIES + ReadSession::SESSION_SETUP_QUERIES
    );
    let limited = CollectionBudget { max_queries: 10 + ReadSession::SESSION_SETUP_QUERIES, ..Default::default() };
    let (mut capture, _) = capture(replies(false), &limited);
    capture.observe().await.unwrap();
    assert_eq!(CollectionStop::from_error(&capture.verify().await.err().unwrap()), CollectionStop::QueryLimit);
    assert_eq!(capture.query_count(), 10);
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    let limited = CollectionBudget { max_snapshot_rows: 1, ..Default::default() };
    let (mut capture, _) = self::capture(replies(false), &limited);
    assert_eq!(CollectionStop::from_error(&capture.observe().await.err().unwrap()), CollectionStop::RowLimit);
    assert_eq!(capture.query_count(), 4);
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn limited_session_visibility_keeps_positive_facts_partial_and_final_visibility_loss_withholds_completion() {
    let budget = CollectionBudget::default();
    let mut rows = replies(false);
    for index in [2, 10] {
        let at = if index == 2 { "2020-01-01T06:00:00Z" } else { "2020-01-01T06:00:02Z" };
        rows[index] =
            Ok(vec![replace(&authority(), &[("database_wide", Val::Int(0)), ("observed_at", Val::Text(at.into()))])]);
    }
    let (mut capture, _) = capture(rows, &budget);
    let frame = capture.observe().await.unwrap();
    assert_eq!(frame.sources[0].state, SourceState::Partial);
    assert!(!frame.sources[0].complete_scope);
    assert_eq!(frame.observations.len(), 2, "positive native facts survive incomplete visibility");
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    let mut rows = replies(false);
    rows[10] = Ok(vec![replace(
        &authority(),
        &[("database_wide", Val::Int(0)), ("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))],
    )]);
    let (mut capture, _) = self::capture(rows, &budget);
    capture.observe().await.unwrap();
    assert!(!capture.verify().await.unwrap());
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn azure_database_cleanup_supports_hyperscale_and_primary_database_under_builtin_safety_while_refusing_unqualified_replicas()
 {
    let platform = azure_platform();
    let bounded = bounded(RECIPE, &CollectionBudget { page_rows: 1, ..Default::default() });
    for hyperscale in [true, false] {
        let azure_primary = if hyperscale {
            culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(5)
        } else {
            replace(
                &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(5),
                &[("replica_id", Val::Null)],
            )
        };
        let rows = azure_replies_from(&azure_primary);
        let mut original = FakeRead::new(vec![Ok(vec![platform.clone()]), Ok(vec![azure_primary])]).with_generation(1);
        let owner = Context::read(&mut original, "fixture.invalid", 1433).await.unwrap();
        let context = cleanup_read_context(&owner, &owner.activity.at).unwrap();
        let approval = crate::telemetry::scripted_profile::builtin(
            context.target,
            context.partition,
            context.database_writable,
            || true,
        );
        let (mut src, _) = capture_from_io(FakeRead::new(rows), &bounded, Some(1), None, Some(approval));
        let frame = src.observe().await.unwrap();
        assert_eq!(frame.context.partition == SourcePartition::Target, !hyperscale);
        let scope = culprit_mssql_knowledge::dataset::IncidentFamily::Cleanup
            .qualify(&frame.context.target, &frame.context.partition);
        if hyperscale {
            assert_eq!(scope.unwrap(), culprit_model::MeasurementScope::Database);
        } else {
            assert!(scope.is_err(), "a target-only read does not prove a compute member");
        }
        assert_eq!(frame.sources[0].state, SourceState::Collected);
        assert_eq!(frame.sources[1].state, SourceState::Unavailable);
        assert_eq!(frame.sources[2].state, SourceState::Collected);
        assert_eq!(frame.observations.len(), 2);
        assert!(src.verify().await.unwrap());
        assert_eq!(src.close().await, SourceShutdown::Quiescent);
    }

    let readonly = replace(
        &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(5),
        &[("replica_id", Val::Null), ("updateability", Val::Text("READ_ONLY".into()))],
    );
    let (mut refused, trace) = capture(vec![Ok(vec![platform]), Ok(vec![readonly])], &CollectionBudget::default());
    assert_eq!(refused.observe().await.err().unwrap().code, ErrorCode::Unsupported);
    assert_eq!(refused.query_count(), 2);
    assert_eq!(refused.close().await, SourceShutdown::Quiescent);
    assert!(sent(&trace).iter().all(|sql| !sql.contains("sys.dm_tran_database_transactions")));
}

#[tokio::test]
async fn a_failed_cleanup_retry_retires_the_prior_observation_before_any_followup_read() {
    let mut script = replies(true);
    let at = script.len() - 3;
    script.insert(at, Err(ReadError::Stopped(CollectionStop::Cancelled)));
    let (mut capture, trace) = capture(script, &CollectionBudget::default());
    capture.observe().await.unwrap();
    let error = capture.observe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    let attempts = capture.query_count();
    assert!(capture.verify().await.is_err());
    assert_eq!(capture.query_count(), attempts);
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
}
