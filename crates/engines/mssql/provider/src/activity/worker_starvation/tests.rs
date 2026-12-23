use super::*;
use crate::resources::test_support::refusal;
use crate::{
    activity::{
        page_targets::tests::participant,
        tests::{details, metadata},
    },
    instance::test_support::{epoch, metadata as platform},
    read::ReadResult,
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_model::ErrorCode;
use culprit_mssql_knowledge::request_work::workers::WorkerStarvationEvidence;
use culprit_protocol::{CollectionBudget, LocalResourceReadScope, SourceShutdown};

pub(crate) fn authority(edition: i64) -> Vec<ReadResult<Vec<Rec>>> {
    if edition == 5 {
        vec![Ok(vec![crate::activity::database_context::tests::row(5)])]
    } else {
        vec![Ok(vec![platform()]), Ok(vec![epoch(100)]), Ok(vec![crate::activity::database_context::tests::row(3)])]
    }
}
pub(crate) fn row(edition: i64) -> Rec {
    let major = Val::Int(if edition == 5 { 12 } else { 16 });
    let server = [("edition", Val::Int(edition)), ("major", major), ("blocking_session_id", Val::Int(0))];
    let raw = replace(&metadata(42), &server);
    let mut fields = raw.columns().map(|(key, value)| (key.to_owned(), value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("worker_visibility".into(), Val::Int(1)),
        ("worker_row_kind".into(), Val::Int(1)),
        ("worker_task_address".into(), Val::Text("0000000000000001".into())),
        ("worker_task_state".into(), Val::Text("RUNNING".into())),
        ("worker_scheduler_id".into(), Val::Int(0)),
        ("worker_node_id".into(), Val::Int(0)),
        ("worker_scheduler_queue_count".into(), Val::Int(1)),
        ("worker_session_id".into(), Val::Int(42)),
        ("worker_request_id".into(), Val::Int(0)),
        ("worker_execution_context_id".into(), Val::Int(1)),
        ("assigned_worker_address".into(), Val::Text("0000000000000002".into())),
        ("worker_current_task_address".into(), Val::Text("0000000000000001".into())),
        ("worker_created_ms_ticks".into(), Val::Int(10)),
        ("task_bound_ms_ticks".into(), Val::Int(11)),
        ("worker_state".into(), Val::Text("RUNNING".into())),
        ("is_preemptive".into(), Val::Int(0)),
        ("worker_waiting_task_address".into(), Val::Null),
        ("worker_wait_session_id".into(), Val::Null),
        ("worker_wait_execution_context_id".into(), Val::Null),
        ("worker_wait_request_id".into(), Val::Null),
        ("worker_wait_scheduler_id".into(), Val::Null),
        ("worker_wait_node_id".into(), Val::Null),
        ("worker_wait_type".into(), Val::Null),
        ("worker_wait_ms".into(), Val::Null),
        ("worker_blocking_task_address".into(), Val::Null),
        ("worker_blocking_session_id".into(), Val::Null),
        ("worker_blocking_execution_context_id".into(), Val::Null),
    ]);
    Rec::of(&fields.iter().map(|(key, value)| (key.as_str(), value.clone())).collect::<Vec<_>>())
}
pub(crate) fn replies(edition: i64) -> Vec<ReadResult<Vec<Rec>>> {
    let mut replies = if edition == 5 { vec![Ok(vec![crate::grants::tests::platform()])] } else { vec![] };
    replies.extend(authority(edition));
    let native = row(edition);
    let check = participant(0, &native);
    replies.extend([
        Ok(vec![native]),
        Ok(vec![check.clone()]),
        Ok(vec![details(42, "SELECT value FROM dbo.orders WHERE id=42")]),
        Ok(vec![check]),
    ]);
    replies.extend(authority(edition));
    replies.extend(authority(edition));
    replies
}
pub(crate) async fn context_from_owner(edition: i64, shared: bool) -> NativeReadContext {
    let mut replies = if edition == 5 { vec![Ok(vec![crate::grants::tests::platform()])] } else { vec![] };
    replies.extend(authority(edition));
    let mut io = FakeRead::new(replies).with_generation(1);
    let owner = crate::local_source::Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
    let mut context = owner.completed(&owner).unwrap();
    if shared {
        let member = owner.source_instance().unwrap();
        context.target = CollectionTarget::Shared(member.clone());
        context.partition = if let Some(instance) = &owner.instance {
            SourcePartition::InstanceLocal { member: Some(member), epoch: Some(instance.capture_epoch().unwrap()) }
        } else {
            owner.source_partition().unwrap()
        };
        context.database_writable = None;
    }
    context
}
async fn expected_from_owner() -> WorkerReadScope {
    let context = context_from_owner(3, false).await;
    WorkerReadScope::Local(LocalResourceReadScope::from_context(&context).unwrap())
}
fn activity_reader(replies: Vec<ReadResult<Vec<Rec>>>) -> ActivityReader<FakeRead> {
    reader_with_io(FakeRead::new(replies).with_generation(1))
}
fn reader_with_io(io: FakeRead) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        io,
        super::super::ReadOptions {
            identity: super::super::IdentityDetail::Endpoint,
            budget: CollectionBudget::default(),
        },
        "fixture.invalid".into(),
        1433,
    )
}
#[tokio::test]
async fn native_worker_projection_reuses_request_decoder_and_two_batched_checks_without_task_to_dop_math() {
    let expected = expected_from_owner().await;
    let mut reader = activity_reader(replies(3));
    let captured = reader.capture_worker_starvation(&expected).await.unwrap();
    assert_eq!(captured.point.tasks.len(), 1);
    assert_eq!(captured.point.requests.len(), 1);
    assert!(captured.point.requests[0].is_qualified());
    assert!(captured.point.requests[0].observation.statement.is_available());
    assert_eq!(reader.query_count(), 10);
    assert!(reader.verify_worker_starvation(&captured.owner, &captured.point.context.observed_until).await.unwrap());
    assert_eq!(reader.query_count(), 13);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.session().closed, 1);
    let inventory = &reader.session().calls[3].sql;
    for native in
        ["sys.dm_os_workers", "sys.dm_os_tasks", "sys.dm_os_waiting_tasks", "worker.worker_address=task.worker_address"]
    {
        assert!(inventory.contains(native));
    }
    assert!(
        !inventory.contains("parallel_worker_count")
            && !inventory.contains("query_plan")
            && !inventory.contains("sys.dm_exec_sql_text")
    );
    assert_eq!(reader.session().calls.iter().filter(|call| call.sql.contains("sys.dm_exec_sql_text")).count(), 1);
}
#[tokio::test]
async fn changed_worker_scope_stops_before_querying_the_population() {
    let context = context_from_owner(3, false).await;
    let mut scope = LocalResourceReadScope::from_context(&context).unwrap();
    scope.database_writable = !scope.database_writable;
    let mut reader = activity_reader(replies(3));
    let refused = reader.capture_worker_starvation(&WorkerReadScope::Local(scope)).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged);
    assert_eq!(reader.query_count(), 3);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.session().closed, 1);
}

#[tokio::test]
async fn every_native_error_stops_followup_checks_and_final_context_even_if_underlying_reader_could_reopen() {
    for index in [3, 4, 5, 6] {
        let mut replies = replies(3);
        replies[index] = Err(refusal(ErrorCode::QueryFailed, 208));
        let expected = expected_from_owner().await;
        let mut reader = activity_reader(replies);
        assert!(reader.capture_worker_starvation(&expected).await.is_err());
        assert_eq!(reader.session().calls.len(), index + 1);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.session().closed, 1);
    }
}
#[tokio::test]
async fn changed_generation_statement_or_missing_request_keeps_raw_assignment_and_withholds_current_sql_attribution() {
    for change in ["missing", "generation", "statement"] {
        let mut replies = replies(3);
        let native = row(3);
        let checked = participant(0, &native);
        let changes = match change {
            "missing" => vec![("checked_session_id", Val::Null), ("checked_request_id", Val::Null)],
            "generation" => vec![("checked_request_generation", Val::Text("2020-01-01T07:58:02".into()))],
            _ => vec![("checked_begin", Val::Int(2))],
        };
        replies[6] = Ok(vec![replace(&checked, &changes)]);
        let expected = expected_from_owner().await;
        let mut reader = activity_reader(replies);
        let captured = reader.capture_worker_starvation(&expected).await.unwrap();
        assert!(!captured.point.requests[0].is_qualified());
        assert!(!captured.point.requests[0].observation.statement.is_available());
        let evidence = WorkerStarvationEvidence::from_point(&captured.point).unwrap();
        assert_eq!(evidence.assigned_workers, 1);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn permission_unknown_role_and_transport_generation_change_cannot_publish_a_worker_point() {
    let expected = expected_from_owner().await;
    let mut denied = replies(3);
    denied[3] = Ok(vec![replace(&row(3), &[("worker_visibility", Val::Int(0))])]);
    let mut reader = activity_reader(denied);
    assert!(reader.capture_worker_starvation(&expected).await.is_err());
    assert_eq!(reader.session().calls.len(), 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let mut reader = reader_with_io(FakeRead::new(replies(3)).with_generation(1).change_generation_at(4));
    assert!(reader.capture_worker_starvation(&expected).await.is_err());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
/// The collector's login has rights on its databases alone, and a pool shows its workers only to a server role.
#[tokio::test]
async fn a_login_without_server_rights_learns_which_right_shows_the_workers() {
    let context = context_from_owner(5, false).await;
    let expected = WorkerReadScope::Local(LocalResourceReadScope::from_context(&context).unwrap());
    let hidden = Ok(vec![replace(&row(5), &[("worker_visibility", Val::Int(0))])]);
    for answer in
        [hidden, Err(refusal(ErrorCode::PermissionDenied, 297)), Err(refusal(ErrorCode::PermissionDenied, 300))]
    {
        let mut replies = replies(5);
        replies[2] = answer;
        let mut reader = activity_reader(replies);
        let error = reader.capture_worker_starvation(&expected).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert!(error.hint.as_ref().is_some_and(|hint| hint.contains("##MS_ServerStateReader##")), "{error:?}");
        assert_eq!(reader.query_count(), 3, "nothing is asked after the refusal");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[test]
fn nullable_worker_endpoint_and_sessionless_wait_decode_do_not_borrow_a_request_or_caller() {
    let missing = replace(
        &row(3),
        &[
            ("worker_current_task_address", Val::Null),
            ("worker_created_ms_ticks", Val::Null),
            ("task_bound_ms_ticks", Val::Null),
            ("worker_state", Val::Null),
            ("is_preemptive", Val::Null),
        ],
    );
    let point = decode::row(&missing, 1).unwrap();
    assert!(point.task.unwrap().assigned_worker().is_none());
    let wait = replace(
        &row(3),
        &[
            ("session_id", Val::Null),
            ("request_id", Val::Null),
            ("worker_waiting_task_address", Val::Text("000000000000000A".into())),
            ("worker_wait_type", Val::Text("THREADPOOL".into())),
        ],
    );
    let decoded = decode::row(&wait, 2).unwrap();
    assert!(decoded.request.is_none());
    assert!(decoded.wait.unwrap().request.is_none());
}

#[tokio::test]
async fn unknown_role_unsupported_layout_and_native_denial_refuse_without_followup_or_zero_population() {
    let expected = expected_from_owner().await;
    let mut unknown = replies(3);
    unknown[2] = Ok(vec![replace(&crate::activity::database_context::tests::row(3), &[("updateability", Val::Null)])]);
    let mut reader = activity_reader(unknown);
    assert!(reader.capture_worker_starvation(&expected).await.is_err());
    assert_eq!(reader.query_count(), 3);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let mut malformed = replies(3);
    let missing = Rec::of(
        &row(3)
            .columns()
            .filter(|(name, _)| *name != "worker_state")
            .map(|(name, value)| (name, value.clone()))
            .collect::<Vec<_>>(),
    );
    malformed[3] = Ok(vec![missing]);
    let mut reader = activity_reader(malformed);
    assert!(reader.capture_worker_starvation(&expected).await.is_err());
    assert_eq!(reader.query_count(), 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let mut denied = replies(3);
    denied[3] = Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut reader = activity_reader(denied);
    let error = reader.capture_worker_starvation(&expected).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_eq!(reader.query_count(), 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[test]
fn task_wait_projection_bounds_multi_edge_parallel_waiting_rows_to_one_row_per_task_address() {
    let query = sql::observation_for(
        super::super::IdentityDetail::Endpoint,
        crate::activity::page_server_reads::Availability::NotApplicable,
        sql::WorkerSelection::Request,
    );
    assert!(
        query.contains("OUTER APPLY (SELECT TOP(1) w.waiting_task_address"),
        "parallel exchange coordinators emit multiple sys.dm_os_waiting_tasks rows for one task_address"
    );
    assert!(!query.contains("LEFT JOIN sys.dm_os_waiting_tasks"));
}
