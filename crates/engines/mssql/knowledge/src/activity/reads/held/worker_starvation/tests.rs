use super::fixture::{context_from_owner, replies, row};
use super::*;
use crate::activity::reads::held::page_targets::fixture::participant;
use crate::activity::reads::held::telemetry::resources::MAX_WORKER_QUERIES;
use crate::activity::reads::held::worker_starvation::{decode, sql};
use crate::request_work::workers::WorkerStarvationEvidence;
use crate::row::{Val, lacks, names, replace};
use crate::session::ReadResult;
use crate::session::scripted::{FakeRead, Pinned, refusal};
use culprit_model::{ErrorCode, SourceState};
use culprit_protocol::{CollectionBudget, LocalResourceReadScope, SourceShutdown};

async fn expected_from_owner() -> WorkerReadScope {
    let context = context_from_owner(3, false).await;
    WorkerReadScope::Local(LocalResourceReadScope::from_context(&context).unwrap())
}
fn activity_reader(replies: Vec<ReadResult<Vec<NativeRow>>>) -> ActivityReader<FakeRead> {
    reader_with_io(FakeRead::new(replies).with_generation(1))
}
fn reader_with_io(io: FakeRead) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        io,
        crate::activity::reads::held::ReadOptions {
            identity: crate::activity::reads::held::IdentityDetail::Endpoint,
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
async fn an_error_in_a_question_that_the_answer_needs_ends_it_there() {
    for index in [3, 4, 6] {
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
/// Somebody begins to change a procedure while the texts are read, so they are read again. That is the longest way.
#[tokio::test]
async fn texts_that_come_too_late_or_are_refused_cost_only_the_texts() {
    use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
    let expected = expected_from_owner().await;
    let whole = activity_reader(replies(3)).capture_worker_starvation(&expected).await.unwrap().point;
    let late = || Err(ReadError::Stopped(CollectionStop::TimedOut));
    let being_changed = || Err(refusal(ErrorCode::Timeout, 1222));
    for (texts, reason, queries) in [
        (vec![late()], PayloadUnavailable::NotInTime, 14),
        (vec![being_changed(), late()], PayloadUnavailable::NotInTime, MAX_WORKER_QUERIES),
        (vec![being_changed(), being_changed()], PayloadUnavailable::SourceUnavailable, 14),
        (vec![Err(refusal(ErrorCode::PermissionDenied, 300))], PayloadUnavailable::Restricted, 13),
        (vec![Err(refusal(ErrorCode::QueryFailed, 208))], PayloadUnavailable::SourceUnavailable, 13),
    ] {
        let mut answers = replies(3);
        answers.splice(5..6, texts);
        let io = FakeRead::new(answers).with_generation(1).with_binding(Pinned).with_query_limit(MAX_WORKER_QUERIES);
        let mut reader = reader_with_io(io);
        let captured = reader.capture_worker_starvation(&expected).await.unwrap();
        let until = &captured.point.context.observed_until;
        assert!(reader.verify_worker_starvation(&captured.owner, until).await.unwrap(), "{reason:?}");
        assert_eq!(reader.query_count(), queries, "{reason:?}");
        assert_eq!(captured.point.requests[0].observation.statement, DefinitionPayload::Unavailable { reason });
        assert_ne!(captured.point, whole);
        // Only the text says whether the statement maintains something, so nobody knows that either.
        let mut with_text = captured.point;
        let (request, known) = (&mut with_text.requests[0].observation, &whole.requests[0].observation);
        assert_eq!(request.statement_maintenance, None);
        (request.statement, request.statement_maintenance) = (known.statement.clone(), known.statement_maintenance);
        assert_eq!(with_text, whole, "everything else is there");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
/// A second question that takes too long has no part that could be missing, so the answer ends there.
#[tokio::test]
async fn a_second_question_that_comes_too_late_ends_the_answer() {
    let expected = expected_from_owner().await;
    let mut answers = replies(3);
    for index in [5, 6] {
        answers[index] = Err(ReadError::Stopped(CollectionStop::TimedOut));
    }
    let mut reader = reader_with_io(FakeRead::new(answers).with_generation(1).with_binding(Pinned));
    let error = reader.capture_worker_starvation(&expected).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    assert_eq!(reader.query_count(), 8, "seven questions, and the driver's own after the first late one");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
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
    let mut changed = replies(3);
    changed[3] = Ok(vec![row(3), replace(&row(3), &[("worker_visibility", Val::Int(0))])]);
    let mut reader = activity_reader(changed);
    assert!(reader.capture_worker_starvation(&expected).await.is_err());
    assert_eq!(reader.session().calls.len(), 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let mut reader = reader_with_io(FakeRead::new(replies(3)).with_generation(1).change_generation_at(4));
    assert!(reader.capture_worker_starvation(&expected).await.is_err());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn a_pool_is_asked_only_in_the_process_that_was_read_as_its_own() {
    use culprit_model::{NativeIdentity, SharedResourceIdentity};
    use culprit_protocol::source_read::SharedReadAuthority;

    let pool = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Pool,
        namespace: NativeIdentity::new("fixture-server"),
        native: NativeIdentity::new("fixture-pool"),
    };
    let mut io = FakeRead::new(replies(5)).with_generation(1);
    let owner = crate::local_source::Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
    let served = NativeReadContext {
        target: CollectionTarget::Shared(pool.clone()),
        partition: owner.partition_of_pool(&pool).unwrap(),
        observed_from: owner.activity.at.clone(),
        observed_until: owner.activity.at.clone(),
        database_writable: None,
    };
    let asked = |context: &NativeReadContext| {
        WorkerReadScope::Shared(crate::source_read::SharedResourceReadScope::from_context(context).unwrap())
    };
    let mut reader = activity_reader(replies(5));
    let point = reader.capture_worker_starvation(&asked(&served)).await.unwrap().point;
    assert_eq!((&point.worker_scope, &point.context.target), (&pool, &served.target));
    assert_eq!(point.context.partition, served.partition);
    assert_eq!(point.tasks.len(), 1);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);

    let another = SourcePartition::InstanceLocal { member: Some(pool), epoch: Some("another start".into()) };
    let restarted = NativeReadContext { partition: another, ..served };
    let mut reader = activity_reader(replies(5));
    let refused = reader.capture_worker_starvation(&asked(&restarted)).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged);
    assert!(reader.session().calls.iter().all(|call| !call.sql.contains("sys.dm_os_workers")));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
/// The collector's login has rights on its databases alone, and a pool shows its workers only to a server role.
#[tokio::test]
async fn a_login_without_server_rights_learns_which_right_shows_the_workers() {
    let context = context_from_owner(5, false).await;
    let expected = WorkerReadScope::Local(LocalResourceReadScope::from_context(&context).unwrap());
    let nothing = [("worker_visibility", Val::Int(0)), ("worker_row_kind", Val::Null)];
    let hidden = Ok(vec![replace(&row(5), &nothing)]);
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
/// The documentation can ask for more than the server does. What it answers then counts, but only as a part.
#[tokio::test]
async fn workers_shown_without_the_documented_right_are_kept_as_a_part() {
    let expected = expected_from_owner().await;
    for (right, complete) in [(0, false), (1, true)] {
        let mut answered = replies(3);
        answered[3] = Ok(vec![replace(&row(3), &[("worker_visibility", Val::Int(right))])]);
        let mut reader = activity_reader(answered);
        let point = reader.capture_worker_starvation(&expected).await.unwrap().point;
        assert_eq!(point.tasks.len(), 1);
        assert_eq!(point.partly_visible, !complete);
        assert_eq!(point.is_complete_scope(), complete);
        assert_eq!(point.coverage().state == SourceState::Collected, complete);
        assert_eq!(WorkerStarvationEvidence::from_point(&point).unwrap().partly_visible, !complete);
        let sql = &reader.session().calls[3].sql;
        assert!(!sql.contains("@worker_visibility=1"), "SQL Server decides what it shows");
    }
    // With the right, an empty answer means that there was nothing.
    let mut empty = replies(3);
    empty[3] = Ok(vec![replace(&row(3), &[("worker_row_kind", Val::Null)])]);
    empty.drain(4..7);
    let point = activity_reader(empty).capture_worker_starvation(&expected).await.unwrap().point;
    assert!(point.tasks.is_empty() && point.is_complete_scope());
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
    unknown[2] = Ok(vec![replace(
        &crate::activity::reads::held::database_context::fixture::row(3),
        &[("updateability", Val::Null)],
    )]);
    let mut reader = activity_reader(unknown);
    assert!(reader.capture_worker_starvation(&expected).await.is_err());
    assert_eq!(reader.query_count(), 3);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let mut malformed = replies(3);
    let missing = NativeRow::of(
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

/// A task that waits for several others has a row for each of them in the list of waiting tasks.
#[test]
fn a_task_has_one_row_however_many_others_it_waits_for() {
    let query = sql::observation_for(
        crate::activity::reads::held::IdentityDetail::Endpoint,
        crate::activity::reads::held::page_server_reads::Availability::NotApplicable,
        sql::WorkerSelection::Request,
    );
    assert!(
        query.contains("OUTER APPLY(SELECT TOP(1) w.* FROM @waiting w WHERE w.task_address=task.task_address)"),
        "{query}"
    );
    assert!(query.contains("FROM sys.dm_os_waiting_tasks WHERE session_id=@P4 OPTION(MAXDOP 1)"), "{query}");
}

#[tokio::test]
async fn a_number_that_a_worker_or_its_request_lacks_does_not_end_the_question() {
    use crate::activity::reads::held::telemetry::HeldRequest;
    let expected = expected_from_owner().await;
    let mut replies = replies(3);
    replies[3] =
        Ok(vec![replace(&row(3), &[("worker_scheduler_queue_count", Val::Int(-1)), ("request_cpu_ms", Val::Int(-1))])]);
    let (read, _) = expected.observe(&mut activity_reader(replies)).await.unwrap();
    assert_eq!(read.point.tasks[0].scheduler_work_queue_count, None);
    assert_eq!(read.point.requests[0].observation.request_counters.as_ref().unwrap().cpu_ms, None);
    let coverage = read.coverage();
    assert_eq!(coverage.unread_counts, [lacks("request_cpu_ms", 1), lacks("worker_scheduler_queue_count", 1)]);
    assert!(coverage.is_valid());
}

/// Without its session, a task would look like one of the server itself.
#[tokio::test]
async fn an_impossible_id_of_a_worker_ends_the_question_and_is_named() {
    let expected = expected_from_owner().await;
    for column in ["worker_session_id", "worker_request_id", "worker_scheduler_id"] {
        let mut replies = replies(3);
        replies[3] = Ok(vec![replace(&row(3), &[(column, Val::Int(1 << 40))])]);
        let refused = activity_reader(replies).capture_worker_starvation(&expected).await.err().unwrap();
        assert!(names(&refused, column), "{column}: {refused:?}");
    }
}

/// A busy server has more tasks than the read returns, and a new connection has a task without a session.
#[test]
fn a_limited_read_returns_the_largest_requests_and_the_longest_waits() {
    use crate::activity::reads::held::{IdentityDetail, page_server_reads::Availability};
    let of = |selection| sql::observation_for(IdentityDetail::Endpoint, Availability::NotApplicable, selection);
    let shared = of(sql::WorkerSelection::Shared);
    let (tasks, waits) = shared.split_once("UNION ALL\n SELECT 2 AS worker_row_kind").unwrap();
    let place = |text: &str| tasks.find(text).unwrap_or_else(|| panic!("{text} in {tasks}"));
    let most_tasks = place("COUNT(*) OVER(PARTITION BY session_id,request_id) DESC");
    assert!(place("ORDER BY CASE WHEN session_id IS NULL THEN 1 ELSE 0 END") < most_tasks);
    assert!(most_tasks < place(") task\n"), "the order decides which tasks are returned");
    assert!(waits.contains("AND (t.session_id IS NULL OR t.session_id<>@@SPID)"));
    assert!(waits.contains("ORDER BY w.wait_duration_ms DESC) task"));
    assert!(!of(sql::WorkerSelection::Request).contains("COUNT(*) OVER"), "one request needs no order");
}
