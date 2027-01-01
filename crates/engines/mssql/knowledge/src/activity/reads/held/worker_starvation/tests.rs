use super::fixture::{
    CHECKED_AFTER, CHECKED_BEFORE, EPOCH, LOAD, SERVER, TASKS, TEXTS, checked, context_from_owner, replies, row,
};
use super::*;
use crate::activity::reads::held::telemetry::resources::MAX_WORKER_QUERIES;
use crate::activity::reads::held::worker_starvation::{decode, sql};
use crate::request_work::workers::WorkerStarvationEvidence;
use crate::row::{Val, lacks, names, replace};
use crate::session::ReadResult;
use crate::session::scripted::{FakeRead, Pinned, refusal};
use culprit_model::coverage::{UnfitRow, UnfitRows};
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
async fn one_batch_says_who_has_the_workers_and_that_their_requests_ran_on() {
    let expected = expected_from_owner().await;
    let mut reader = activity_reader(replies(3));
    let (point, _) = reader.capture_worker_starvation(&expected).await.unwrap();
    assert_eq!(point.tasks.len(), 1);
    assert_eq!(point.requests.len(), 1);
    assert!(point.requests[0].is_qualified());
    assert!(point.requests[0].observation.statement.is_available());
    assert_eq!(reader.query_count(), 7, "source proofs, load, worker batch, and text");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.session().closed, 1);
    let inventory = &reader.session().calls[CHECKED_BEFORE].sql;
    for native in
        ["sys.dm_os_workers", "sys.dm_os_tasks", "sys.dm_os_waiting_tasks", "worker.worker_address=task.worker_address"]
    {
        assert!(inventory.contains(native));
    }
    for costly in ["sys.dm_exec_query_plan", "sys.dm_exec_text_query_plan", "sys.dm_exec_sql_text"] {
        assert!(!inventory.contains(costly), "{costly}");
    }
    assert_eq!(reader.session().calls.iter().filter(|call| call.sql.contains("sys.dm_exec_sql_text")).count(), 1);
}
#[tokio::test]
async fn changed_worker_scope_stops_before_querying_the_population() {
    let context = context_from_owner(3, false).await;
    let mut scope = LocalResourceReadScope::from_context(&context).unwrap();
    scope.database_writable = scope.database_writable.map(|writable| !writable);
    let mut reader = activity_reader(replies(3));
    let refused = reader.capture_worker_starvation(&WorkerReadScope::Local(scope)).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged);
    assert_eq!(reader.query_count(), 3);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.session().closed, 1);
}

#[tokio::test]
async fn the_first_worker_read_requires_a_fresh_load_sample_before_asking_for_workers() {
    for (edition, index, high) in
        [(3, LOAD, ("runnable_tasks", Val::Int(10))), (5, LOAD - 1, ("avg_cpu_percent", Val::Float(95.0)))]
    {
        let context = context_from_owner(edition, false).await;
        let expected = WorkerReadScope::Local(LocalResourceReadScope::from_context(&context).unwrap());
        for stop in [CollectionStop::Pressure, CollectionStop::PressureUnavailable] {
            let mut answers = replies(edition);
            let load = answers[index].as_mut().unwrap();
            if stop == CollectionStop::Pressure {
                load[0] = replace(&load[0], std::slice::from_ref(&high));
            } else {
                load.clear();
            }
            let mut reader = activity_reader(answers);
            let error = reader.capture_worker_starvation(&expected).await.err().unwrap();
            assert_eq!(CollectionStop::from_error(&error), stop);
            assert_eq!(reader.session().calls.len(), index + 1);
            let expected_load = if edition == 5 {
                crate::resources::reads::sql::DATABASE.latest()
            } else {
                crate::resources::instance::pressure::instance_pressure_sql()
            };
            assert_eq!(reader.session().calls[index].sql, expected_load);
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
            assert_eq!(reader.session().closed, 1);
        }
    }
}

#[tokio::test]
async fn an_error_in_a_question_that_the_answer_needs_ends_it_there() {
    for index in [CHECKED_BEFORE, TASKS, CHECKED_AFTER, SERVER] {
        let mut replies = replies(3);
        replies[index] = Err(refusal(ErrorCode::QueryFailed, 208));
        let expected = expected_from_owner().await;
        let mut reader = activity_reader(replies);
        assert!(reader.capture_worker_starvation(&expected).await.is_err());
        assert_eq!(
            reader.session().calls.len(),
            if index == SERVER { 6 } else { 5 },
            "nothing is asked after a failed question"
        );
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.session().closed, 1);
    }
}
/// Without a free worker the time of the whole read can be over by then. Nothing is asked after the texts, so the answer
/// about the workers stays. If somebody begins to change a procedure meanwhile, they are read again.
#[tokio::test]
async fn texts_that_come_too_late_or_are_refused_cost_only_the_texts() {
    use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
    let expected = expected_from_owner().await;
    let (whole, _) = activity_reader(replies(3)).capture_worker_starvation(&expected).await.unwrap();
    let late = || Err(ReadError::Stopped(CollectionStop::TimedOut));
    let being_changed = || Err(refusal(ErrorCode::Timeout, 1222));
    for (texts, reason, queries) in [
        (vec![late()], PayloadUnavailable::NotInTime, 7),
        (vec![being_changed(), late()], PayloadUnavailable::NotInTime, 8),
        (vec![being_changed(), being_changed()], PayloadUnavailable::SourceUnavailable, 8),
        (vec![Err(refusal(ErrorCode::PermissionDenied, 300))], PayloadUnavailable::Restricted, 7),
        (vec![Err(refusal(ErrorCode::QueryFailed, 208))], PayloadUnavailable::SourceUnavailable, 7),
    ] {
        let mut answers = replies(3);
        answers.splice(TEXTS..=TEXTS, texts);
        let io = FakeRead::new(answers).with_generation(1).with_binding(Pinned).with_query_limit(MAX_WORKER_QUERIES);
        let mut reader = reader_with_io(io);
        let (point, _) = reader.capture_worker_starvation(&expected).await.unwrap();
        assert_eq!(reader.query_count(), queries, "{reason:?}");
        assert_eq!(point.requests[0].observation.statement, DefinitionPayload::Unavailable { reason });
        assert_ne!(point, whole);
        // Only the text says whether the statement maintains something, so nobody knows that either.
        let mut with_text = point;
        let (request, known) = (&mut with_text.requests[0].observation, &whole.requests[0].observation);
        assert_eq!(request.statement_maintenance, None);
        (request.statement, request.statement_maintenance) = (known.statement.clone(), known.statement_maintenance);
        assert_eq!(with_text, whole, "everything else is there");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
/// The batch has all of the time that is left, so nothing can be asked after it.
#[tokio::test]
async fn a_batch_that_comes_too_late_ends_the_answer() {
    let expected = expected_from_owner().await;
    let mut answers = replies(3);
    answers[CHECKED_BEFORE] = Err(ReadError::Stopped(CollectionStop::TimedOut));
    let mut reader = reader_with_io(FakeRead::new(answers).with_generation(1).with_binding(Pinned));
    let error = reader.capture_worker_starvation(&expected).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    assert_eq!(reader.query_count(), 5);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
/// The batch also checks requests that the read doesn't keep, such as those of the server itself. But a request that it
/// didn't check would look like one that ended.
#[tokio::test]
async fn a_request_that_the_batch_did_not_check_ends_the_answer_and_one_more_changes_nothing() {
    let expected = expected_from_owner().await;
    let another = checked(&replace(&row(3), &[("session_id", Val::Int(43))]));
    let both = vec![another.clone(), checked(&row(3))];
    for (rows, read) in [(vec![], false), (vec![another], false), (both, true)] {
        for check in [CHECKED_BEFORE, CHECKED_AFTER] {
            let mut answers = replies(3);
            answers[check] = Ok(rows.clone());
            let answer = activity_reader(answers).capture_worker_starvation(&expected).await;
            assert_eq!(answer.is_ok_and(|(point, _)| point.requests[0].is_qualified()), read);
        }
    }
}
#[tokio::test]
async fn changed_generation_statement_or_missing_request_keeps_raw_assignment_and_withholds_current_sql_attribution() {
    for change in ["missing", "generation", "statement"] {
        let mut replies = replies(3);
        let native = row(3);
        let checked = checked(&native);
        let changes = match change {
            "missing" => vec![("checked_session_id", Val::Null), ("checked_request_id", Val::Null)],
            "generation" => vec![("checked_request_generation", Val::Text("2020-01-01T07:58:02".into()))],
            _ => vec![("checked_begin", Val::Int(2))],
        };
        replies[CHECKED_AFTER] = Ok(vec![replace(&checked, &changes)]);
        let expected = expected_from_owner().await;
        let mut reader = activity_reader(replies);
        let (point, _) = reader.capture_worker_starvation(&expected).await.unwrap();
        assert!(!point.requests[0].is_qualified());
        assert!(!point.requests[0].observation.statement.is_available());
        let evidence = WorkerStarvationEvidence::from_point(&point).unwrap();
        assert_eq!(evidence.assigned_workers, 1);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
/// This read is asked when no worker is free. One request went on to its next statement between the rows of its tasks, and
/// that refused the workers of everybody.
#[tokio::test]
async fn a_request_that_goes_on_while_its_tasks_are_listed_keeps_them_and_names_no_statement() {
    let expected = expected_from_owner().await;
    let another_task = |task: &str, worker: &str| {
        let task = Val::Text(format!("{task:0>16}"));
        let worker = ("assigned_worker_address", Val::Text(format!("{worker:0>16}")));
        [("worker_task_address", task.clone()), ("worker_current_task_address", task), worker]
    };
    let of_session_43 = [("session_id", Val::Int(43)), ("worker_session_id", Val::Int(43))];
    let other = replace(&replace(&row(3), &another_task("3", "4")), &of_session_43);
    let without_worker = [
        ("worker_row_kind", Val::Int(2)),
        ("worker_waiting_task_address", Val::Text("0000000000000005".into())),
        ("worker_wait_session_id", Val::Int(42)),
        ("worker_wait_request_id", Val::Int(0)),
        ("worker_wait_type", Val::Text("THREADPOOL".into())),
    ];
    for later in [another_task("5", "6").to_vec(), without_worker.to_vec()] {
        let next = replace(&replace(&row(3), &later), &[("statement_start", Val::Int(8))]);
        let mut answers = replies(3);
        answers[TASKS] = Ok(vec![row(3), next.clone(), other.clone()]);
        for check in [CHECKED_BEFORE, CHECKED_AFTER] {
            answers[check] = Ok(vec![checked(&next), checked(&other)]);
        }
        let mut reader = activity_reader(answers);
        let (point, _) = reader.capture_worker_starvation(&expected).await.unwrap();
        assert_eq!(point.tasks.len() + point.threadpool_waits.len(), 3);
        assert!(!point.is_complete_scope(), "the coverage says that a request went on");
        let [request, other] = point.requests.as_slice() else { panic!("both requests") };
        let named = point.tasks.iter().map(|task| &task.request);
        let named = named.chain(point.threadpool_waits.iter().map(|wait| &wait.request)).flatten();
        assert_eq!(named.filter(|key| *key == &request.observation.key).count(), 2);
        assert_eq!(request.context(), TaskRequestContext::Unverified);
        assert!(request.observation.statement_identity.is_none() && request.observation.code.is_none());
        assert!(!request.observation.statement.is_available());
        assert!(other.is_qualified() && other.observation.statement.is_available());
        let texts = reader.session().calls.last().unwrap();
        assert!(texts.sql.contains("sys.dm_exec_sql_text"));
        assert_eq!(texts.limit, 1, "nobody asks for the text of the one that went on");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_task_that_is_listed_twice_costs_only_itself() {
    let expected = expected_from_owner().await;
    let address = |address: &str| {
        let address = || Val::Text(address.into());
        let own = [("worker_task_address", address()), ("worker_current_task_address", address())];
        replace(&row(3), &own)
    };
    let twice = replace(&address("0000000000000009"), &[("assigned_worker_address", Val::Null)]);
    let mut answers = replies(3);
    answers[TASKS] = Ok(vec![twice.clone(), row(3), twice]);
    let mut reader = activity_reader(answers);
    let (point, hidden) = reader.capture_worker_starvation(&expected).await.unwrap();
    assert_eq!(point.tasks.iter().map(|task| task.address.as_str()).collect::<Vec<_>>(), ["0000000000000001"]);
    let (unread_counts, unfit_rows) = (reader.unread_of_record(), reader.unfit.clone());
    assert_eq!(unfit_rows, [UnfitRows { why: UnfitRow::ListedTwice, rows: 2 }]);
    let read = crate::request_work::workers::WorkerStarvationRead { point, hidden, unread_counts, unfit_rows };
    assert!(!read.coverage().complete_scope, "such a list proves nobody's absence");
}

#[tokio::test]
async fn conflicting_worker_visibility_cannot_publish_a_worker_point() {
    let expected = expected_from_owner().await;
    let mut changed = replies(3);
    changed[TASKS] = Ok(vec![row(3), replace(&row(3), &[("worker_visibility", Val::Int(0))])]);
    let mut reader = activity_reader(changed);
    assert!(reader.capture_worker_starvation(&expected).await.is_err());
    assert_eq!(reader.session().calls.len(), 5);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn the_load_census_and_final_proof_belong_to_one_connection() {
    let expected = expected_from_owner().await;
    for (last_reply, calls) in [(LOAD, 4), (CHECKED_AFTER, 5), (SERVER, 6)] {
        let session = FakeRead::new(replies(3)).with_generation(1).change_generation_at((last_reply + 1) as u32);
        let mut reader = reader_with_io(session);
        let refused = reader.capture_worker_starvation(&expected).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged);
        assert_eq!(reader.query_count(), calls);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.session().closed, 1);
    }
}

#[tokio::test]
async fn a_pool_is_asked_only_in_the_process_that_was_read_as_its_own() {
    use culprit_model::{NativeIdentity, SharedResourceIdentity};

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
        WorkerReadScope::Shared(culprit_protocol::SharedResourceReadScope::from_context(context).unwrap())
    };
    let mut reader = activity_reader(replies(5));
    let (point, _) = reader.capture_worker_starvation(&asked(&served)).await.unwrap();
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
        replies[TASKS - 1] = answer;
        let mut reader = activity_reader(replies);
        let error = reader.capture_worker_starvation(&expected).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert!(error.hint.as_ref().is_some_and(|hint| hint.contains("##MS_ServerStateReader##")), "{error:?}");
        assert_eq!(reader.query_count(), 4, "nothing is asked after the batch");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
/// The documentation can ask for more than the server does. What it answers then counts, but only as a part.
#[tokio::test]
async fn workers_shown_without_the_documented_right_are_kept_as_a_part() {
    let expected = expected_from_owner().await;
    for (right, complete) in [(0, false), (1, true)] {
        let mut answered = replies(3);
        answered[TASKS] = Ok(vec![replace(&row(3), &[("worker_visibility", Val::Int(right))])]);
        let mut reader = activity_reader(answered);
        let (point, _) = reader.capture_worker_starvation(&expected).await.unwrap();
        assert_eq!(point.tasks.len(), 1);
        assert_eq!(point.partly_visible, !complete);
        assert_eq!(point.is_complete_scope(), complete);
        assert_eq!(point.coverage().state == SourceState::Collected, complete);
        assert_eq!(WorkerStarvationEvidence::from_point(&point).unwrap().partly_visible, !complete);
        let sql = &reader.session().calls[CHECKED_BEFORE].sql;
        assert!(!sql.contains("@worker_visibility=1"), "SQL Server decides what it shows");
    }
    // With the right, an empty answer means that there was nothing.
    let mut empty = replies(3);
    empty[TASKS] = Ok(vec![replace(&row(3), &[("worker_row_kind", Val::Null)])]);
    empty[CHECKED_BEFORE] = Ok(vec![]);
    empty[CHECKED_AFTER] = Ok(vec![]);
    let _no_texts = empty.remove(TEXTS);
    let (point, _) = activity_reader(empty).capture_worker_starvation(&expected).await.unwrap();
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
    malformed[TASKS] = Ok(vec![missing]);
    let mut reader = activity_reader(malformed);
    assert!(reader.capture_worker_starvation(&expected).await.is_err());
    assert_eq!(reader.query_count(), 5);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let mut denied = replies(3);
    denied[TASKS] = Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut reader = activity_reader(denied);
    let error = reader.capture_worker_starvation(&expected).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_eq!(reader.query_count(), 5);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// A task that waits for several others has a row for each of them in the list of waiting tasks.
#[test]
fn a_task_has_one_row_however_many_others_it_waits_for() {
    let query = sql::of_request(
        crate::activity::reads::held::IdentityDetail::Endpoint,
        crate::activity::reads::held::page_server_reads::Availability::NotApplicable,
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
    replies[TASKS] =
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
        replies[TASKS] = Ok(vec![replace(&row(3), &[(column, Val::Int(1 << 40))])]);
        let refused = activity_reader(replies).capture_worker_starvation(&expected).await.err().unwrap();
        assert!(names(&refused, column), "{column}: {refused:?}");
    }
}

/// A busy server has more tasks than the read returns, and a new connection has a task without a session. On SQL Server
/// 2022 this chose the same rows in the same order as one statement with a sort, in 40 made-up lists of up to 3,000 tasks.
#[test]
fn a_limited_read_returns_the_largest_requests_and_the_longest_waits() {
    use crate::activity::reads::held::{IdentityDetail, page_server_reads::Availability};
    let shared = sql::answer(IdentityDetail::Endpoint, Availability::NotApplicable);
    let steps = shared.split("INSERT /* culprit */ ").skip(1).collect::<Vec<_>>();
    let [tasks, requests, largest, queue, longest] = steps.as_slice() else { panic!("{shared}") };
    assert!(tasks.contains("FROM sys.dm_os_tasks WHERE session_id IS NULL OR session_id<>@@SPID"));
    assert!(requests.contains("CASE WHEN session_id IS NULL THEN 1 ELSE 0 END,COUNT(*),session_id,request_id"));
    assert!(largest.contains("SELECT TOP(@P2) 1,"));
    assert!(largest.contains("ORDER BY r.no_session,r.tasks DESC,r.session_id DESC,r.request_id,t.exec_context_id"));
    assert!(queue.contains("t.worker_address IS NULL AND t.task_state=N'PENDING'"));
    assert!(longest.contains("SELECT TOP(@P3) 2,") && longest.contains("ORDER BY wait_duration_ms DESC"));
    let one = sql::of_request(IdentityDetail::Endpoint, Availability::NotApplicable);
    assert!(!one.contains("ORDER BY"), "one request needs no order");
}

/// A request keeps its workers while it queues for query memory, and a sort would queue there too. Each table is filled in
/// the order in which it's read, and the server is told to expect few rows, or it sorts what it inserts.
#[test]
fn the_choice_of_the_tasks_needs_no_query_memory() {
    use crate::activity::reads::held::{IdentityDetail, page_server_reads::Availability};
    let shared = sql::answer(IdentityDetail::Endpoint, Availability::NotApplicable);
    let (chosen, _) = shared.split_once("DECLARE @began").unwrap();
    let every = "TOP(@every)";
    assert_eq!(chosen.matches(every).count(), 3, "{chosen}");
    for step in chosen.split("INSERT /* culprit */ ").skip(1) {
        assert_eq!(step.contains(every), step.contains("OPTIMIZE FOR(@every=1)"), "{step}");
        assert_eq!(step.contains("GROUP BY"), step.contains("ORDER GROUP"), "{step}");
        assert_eq!(step.contains(" JOIN "), step.contains("LOOP JOIN"), "{step}");
        assert!(!step.contains(" OVER("), "{step}");
    }
    // Where there is an order, an index has it already.
    for (index, order) in [
        ("CLUSTERED(session_id,request_id,exec_context_id)", "GROUP BY session_id,request_id "),
        (
            "UNIQUE CLUSTERED(no_session,tasks DESC,session_id DESC,request_id)",
            "ORDER BY r.no_session,r.tasks DESC,r.session_id DESC,r.request_id,t.exec_context_id",
        ),
        ("CLUSTERED(wait_duration_ms DESC)", "ORDER BY wait_duration_ms DESC"),
    ] {
        assert!(chosen.contains(index) && chosen.contains(order), "{index} {order}");
    }
}

/// The checks stand on both sides of the look at the tasks, and the server comes last. SQL Server answers in this order.
#[test]
fn the_batch_asks_in_the_order_in_which_its_results_are_read() {
    use crate::activity::reads::held::{IdentityDetail, page_server_reads::Availability};
    for identity in [IdentityDetail::Endpoint, IdentityDetail::AzureDatabase] {
        let batch = sql::answer(identity, Availability::NotApplicable);
        let (before, rest) = batch.split_once("SELECT 1 AS worker_row_kind").unwrap();
        let (tasks, _) = rest.split_once("AS asked_session_id").unwrap();
        assert_eq!(before.matches("AS asked_session_id").count(), 1);
        assert_eq!(batch.matches("AS asked_session_id").count(), 2);
        // The tasks have the time from before the first check.
        assert!(before.contains("DECLARE @began datetime2=@at;\nSET @at=SYSUTCDATETIME();"));
        assert!(before.contains("SET @at=@began;"));
        assert!(tasks.contains("SET @at=SYSUTCDATETIME();"), "{tasks}");
        assert_eq!(batch.matches("DECLARE /* culprit */ @at ").count(), 1, "SQL Server refuses a second one");
    }
}

/// SQL Server keeps no plan for a batch with a longer literal. This one took 330 ms of processor time instead of 55 then.
#[test]
fn the_batch_has_no_literal_that_costs_it_its_plan() {
    use crate::activity::reads::held::{IdentityDetail, page_server_reads::Availability};
    for identity in [IdentityDetail::Endpoint, IdentityDetail::AzureDatabase] {
        let batch = sql::answer(identity, Availability::Available);
        let longest = batch.split('\'').skip(1).step_by(2).map(|part| 2 * part.encode_utf16().count()).max().unwrap();
        assert!(longest < 8 << 10, "{longest}");
    }
}

/// An instance needs both full source proofs. The text may take a second attempt.
#[tokio::test]
async fn the_longest_way_takes_all_of_the_statements_that_the_read_may_send() {
    use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
    let expected = expected_from_owner().await;
    let mut answers = replies(3);
    let texts = [Err(refusal(ErrorCode::Timeout, 1222)), Err(ReadError::Stopped(CollectionStop::TimedOut))];
    answers.splice(TEXTS..=TEXTS, texts);
    let io = FakeRead::new(answers).with_generation(1).with_binding(Pinned).with_query_limit(MAX_WORKER_QUERIES);
    let mut reader = reader_with_io(io);
    let (point, _) = reader.capture_worker_starvation(&expected).await.unwrap();
    assert_eq!(reader.query_count(), MAX_WORKER_QUERIES);
    let text = &point.requests[0].observation.statement;
    assert_eq!(*text, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotInTime });
}

#[tokio::test]
async fn a_server_that_restarted_in_the_batch_ends_the_answer() {
    let expected = expected_from_owner().await;
    let mut answers = replies(3);
    let server = answers[EPOCH].as_ref().unwrap()[0].clone();
    answers[EPOCH] = Ok(vec![replace(&server, &[("started_at_ticks", Val::Int(101))])]);
    let refused = activity_reader(answers).capture_worker_starvation(&expected).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged);
}
