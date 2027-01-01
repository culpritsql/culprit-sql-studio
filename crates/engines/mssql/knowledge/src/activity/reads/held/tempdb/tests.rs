use super::fixture::{context, reader, replies, task};
use super::*;
use crate::activity::reads::held::fixture::{details, without_statement};
use crate::activity::reads::held::page_targets::fixture::participant;
use crate::row::{Val, replace};
use crate::session::scripted::refusal;
use crate::session::{ReadError, ReadResult};
use crate::source_read::named_statement::NamedStatement;
use culprit_model::Counter;
use culprit_model::ErrorCode;
use culprit_model::coverage::UnfitRow;
use culprit_model::plan::DefinitionPayload;
use std::collections::BTreeSet;

fn without_the_right() -> NativeRow {
    replace(&context(), &[("task_space_permission", Val::Int(0))])
}

#[tokio::test]
async fn parallel_tasks_share_one_guarded_request_read_without_summing_allocations_or_session_totals() {
    let mut reader = reader(replies(vec![task(0), task(1)]));
    let captured = reader.capture_task_space().await.unwrap();
    assert!(!captured.limited && captured.context_complete);
    let rows = &captured.snapshot.observations;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].user_allocated_pages, Some(Counter::new(9_223_372_036_854_775_807)));
    assert_eq!(rows[0].user_deallocated_pages, Some(Counter::new(0)));
    assert_eq!(rows[0].internal_allocated_pages, None);
    assert_eq!(rows[0].internal_deallocated_pages, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(rows[0].bytes_per_page, 8192);
    assert_ne!(rows[0].key().unwrap(), rows[1].key().unwrap());
    assert!(rows.iter().all(|row| row.request_context() == TaskRequestContext::CheckedAtBounds));
    assert!(rows.iter().all(|row|matches!(&row.request.as_ref().unwrap().statement,DefinitionPayload::Available{text,..}if!text.contains("42"))));
    assert_eq!(reader.query_count(), 6);
    assert_eq!(reader.session().calls[2].limit, 1);
    assert_eq!(reader.session().calls[3].limit, 1);
    assert_eq!(reader.session().calls[4].limit, 1);
    assert_eq!(reader.session().calls[1].limit, 201);
    let sql = &reader.session().calls[1].sql;
    for forbidden in
        ["ORDER BY", "GROUP BY", "SUM(", "sys.dm_db_session_space_usage", "sys.dm_exec_query_plan", "sys.dm_os_tasks"]
    {
        assert!(!sql.contains(forbidden), "{forbidden}");
    }
    assert!(sql.contains("su.session_id<>@@SPID"));
    assert!(reader.session().calls.iter().all(|call| call.sql.contains("LOOP JOIN")));
}

/// The plan is asked for by what the server says in these rows. If they are read in another form than the plan cache takes,
/// no plan is ever asked for, and nothing says so.
#[tokio::test]
async fn a_task_of_the_server_names_the_statement_and_the_plan_that_the_plan_cache_is_asked_for() {
    let keeps = [("user_allocated_pages", Val::Int(8)), ("internal_allocated_pages", Val::Int(9_007_199_254_741_001))];
    let captured = reader(replies(vec![replace(&task(0), &keeps)])).capture_task_space().await.unwrap();
    let named = NamedStatement::of_task(&captured.snapshot.observations[0]).expect("the server named both");
    let asked_for = [&named.locator.plan_handle, &named.locator.sql_handle].map(|handle| handle.is_literal());
    assert_eq!(asked_for, [true, true]);
    assert!(NamedStatement::are_askable(&[named]));
}

#[tokio::test]
async fn a_negative_page_count_is_missing_from_its_task_and_named_in_the_coverage() {
    let negative = replace(&task(1), &[("user_deallocated_pages", Val::Int(-8))]);
    let mut reader = reader(replies(vec![task(0), negative]));
    let captured = reader.capture_task_space().await.unwrap();
    let released = captured.snapshot.observations.iter().map(|row| row.user_deallocated_pages).collect::<Vec<_>>();
    assert_eq!(released, [Some(Counter::new(0)), None]);
    let read = crate::request_work::task_space::TaskSpaceRead {
        hidden: Default::default(),
        context: culprit_protocol::NativeReadContext {
            target: captured.context.activity.database.clone().into(),
            partition: captured.context.source_partition().unwrap(),
            observed_from: captured.snapshot.observed_from.clone(),
            observed_until: captured.snapshot.observed_until.clone(),
            database_writable: captured.context.activity.writable,
        },
        snapshot: captured.snapshot,
        unread_counts: captured.unread_counts,
        unfit_rows: captured.unfit_rows,
        part: None,
        failure: None,
    };
    let coverage = read.coverage().unwrap();
    assert!(coverage.fully_observed());
    assert_eq!(
        coverage.unread_counts_message().unwrap().render(),
        "1 row of task space had a number in user_deallocated_pages that can't be a count, so it's shown without it."
    );
}

#[tokio::test]
async fn changed_missing_or_recycled_request_checks_keep_native_counts_without_stale_sql_or_handles() {
    for (field, value, expected) in [
        ("checked_session_generation", Val::Text("2020-01-01T07:30:00".into()), TaskRequestContext::Changed),
        ("checked_request_generation", Val::Text("2020-01-01T07:59:00".into()), TaskRequestContext::Changed),
        ("checked_begin", Val::Int(2), TaskRequestContext::Changed),
        ("checked_request_id", Val::Null, TaskRequestContext::Missing),
    ] {
        let mut sequence = replies(vec![task(0)]);
        sequence[4] = Ok(vec![replace(&participant(0, &task(0)), &[(field, value)])]);
        let captured = reader(sequence).capture_task_space().await.unwrap();
        let row = &captured.snapshot.observations[0];
        assert_eq!(row.request_context(), expected);
        assert!(!row.request.as_ref().unwrap().statement.is_available());
        assert!(row.statement_identity.is_none() && row.plan_identity.is_none());
        assert!(!captured.context_complete);
        assert_eq!(row.user_allocated_pages, Some(Counter::new(9_223_372_036_854_775_807)));
    }
}

/// The list saw one request before its first statement, or between two. That refused the tasks of every other request too.
#[tokio::test]
async fn a_request_that_begins_a_statement_after_the_list_keeps_its_task_and_those_of_the_others() {
    let other = replace(&task(0), &[("session_id", Val::Int(43)), ("task_session_id", Val::Int(43))]);
    let listed = without_statement(&task(0));
    for (before, after) in [(&listed, &listed), (&listed, &task(0)), (&task(0), &task(0))] {
        let mut sequence = replies(vec![listed.clone(), other.clone()]);
        let sql = "SELECT value FROM dbo.orders WHERE id=42";
        sequence[2] = Ok(vec![participant(0, before), participant(1, &other)]);
        sequence[3] = Ok(vec![details(0, sql), details(1, sql)]);
        sequence[4] = Ok(vec![participant(0, after), participant(1, &other)]);
        let captured = reader(sequence).capture_task_space().await.unwrap();
        assert!(captured.context_complete);
        let [row, other] = captured.snapshot.observations.as_slice() else { panic!("the tasks of both") };
        assert_eq!(row.user_allocated_pages, Some(Counter::new(9_223_372_036_854_775_807)));
        assert_eq!(row.request_context(), TaskRequestContext::CheckedAtBounds);
        assert!(row.statement_identity.is_none() && row.plan_identity.is_none());
        let request = row.request.as_ref().unwrap();
        assert!(!request.statement.is_available());
        assert!(request.code.as_ref().and_then(|code| code.batch()).is_some_and(DefinitionPayload::is_available));
        assert!(other.statement_identity.is_some() && other.request.as_ref().unwrap().statement.is_available());
    }
}

/// One request went on to its next statement between the rows of its two tasks. That refused the tasks of every other
/// request too.
#[tokio::test]
async fn a_request_that_goes_on_while_its_tasks_are_listed_keeps_them_and_names_no_statement() {
    let other = replace(&task(0), &[("session_id", Val::Int(43)), ("task_session_id", Val::Int(43))]);
    for next in [("sql_handle", Val::Text("EF".repeat(64))), ("statement_start", Val::Int(8))] {
        let next = replace(&task(1), &[next]);
        let mut sequence = replies(vec![task(0), next.clone(), other.clone()]);
        for check in [2, 4] {
            sequence[check] = Ok(vec![participant(0, &next), participant(1, &other)]);
        }
        let mut reader = reader(sequence);
        let captured = reader.capture_task_space().await.unwrap();
        assert!(!captured.context_complete, "the coverage says that a request went on");
        let [first, second, other] = captured.snapshot.observations.as_slice() else { panic!("the tasks of both") };
        for (row, execution) in [(first, "0"), (second, "1")] {
            assert_eq!((&*row.task.session_id, &*row.task.execution_context_id), ("42", execution));
            assert_eq!(row.user_allocated_pages, Some(Counter::new(9_223_372_036_854_775_807)));
            assert_eq!(row.request_context(), TaskRequestContext::Unverified);
            assert!(row.statement_identity.is_none() && row.plan_identity.is_none());
            let request = row.request.as_ref().unwrap();
            assert_eq!(request.key.session.id, "42");
            assert!(request.statement_identity.is_none() && request.code.is_none());
            assert!(!request.statement.is_available());
        }
        assert_eq!(other.request_context(), TaskRequestContext::CheckedAtBounds);
        assert!(other.statement_identity.is_some() && other.request.as_ref().unwrap().statement.is_available());
        assert_eq!(reader.session().calls[3].limit, 1, "nobody asks for the text of the one that went on");
    }
}

/// SQL Server decides whether it shows them, also to a regular read. An incident can open from the tasks that it shows.
#[tokio::test]
async fn tasks_that_come_without_the_right_are_kept_as_a_part_and_never_read_as_none() {
    for is_regular in [false, true] {
        let answer = async |answers| {
            let mut reader = reader(answers);
            let captured = match is_regular {
                true => reader.capture_task_space_telemetry().await,
                false => reader.capture_task_space().await,
            };
            (captured, reader)
        };
        let mut answered = replies(vec![task(0)]);
        answered[0] = Ok(vec![without_the_right()]);
        let (captured, reader) = answer(answered).await;
        let captured = captured.unwrap();
        assert_eq!(captured.snapshot.observations.len(), 1);
        assert!(captured.partly_visible && !captured.limited);
        let missing = format!("{:?}", captured.failure.unwrap());
        assert!(missing.contains("##MS_ServerStateReader##"), "{missing}");
        assert!(reader.session().calls[0].sql.contains("'Basic','S0','S1','ElasticPool','System'"));
        assert!(!answer(replies(vec![task(0)])).await.0.unwrap().partly_visible);

        let nothing = || Ok(vec![super::fixture::no_task()]);
        let mut unanswered = vec![Err(refusal(ErrorCode::PermissionDenied, 300))];
        if is_regular {
            // A quiet database is no refusal. That would let the next read wait for longer, and it can be the one that matters.
            let without = || Ok(vec![without_the_right()]);
            let (captured, _) = answer(vec![without(), nothing(), without()]).await;
            let captured = captured.unwrap();
            assert!(captured.snapshot.observations.is_empty() && captured.partly_visible);
            assert!(format!("{:?}", captured.failure).contains("##MS_ServerStateReader##"));
        } else {
            unanswered.push(nothing());
        }
        for refused in unanswered {
            let (captured, reader) = answer(vec![Ok(vec![without_the_right()]), refused]).await;
            let error = captured.err().unwrap();
            assert_eq!(error.code, ErrorCode::PermissionDenied);
            assert!(error.hint.unwrap().contains("##MS_ServerStateReader##"));
            assert_eq!(reader.query_count(), 2);
        }
    }
}

#[tokio::test]
async fn native_rows_without_current_request_stay_unowned_without_sql_enrichment() {
    let native = replace(&task(0), &[("session_id", Val::Null), ("request_id", Val::Null)]);
    let mut reader = reader(vec![Ok(vec![context()]), Ok(vec![native]), Ok(vec![context()])]);
    let captured = reader.capture_task_space().await.unwrap();
    let row = &captured.snapshot.observations[0];
    assert!(row.request.is_none());
    assert_eq!(row.request_context(), TaskRequestContext::Unverified);
    assert!(!captured.context_complete);
    assert_eq!(reader.query_count(), 3);
}

/// The server has one task more than fits, and `large` is what it says about those that hold much.
fn cut(large: ReadResult<Vec<NativeRow>>) -> Vec<ReadResult<Vec<NativeRow>>> {
    let mut cut = replies((0..=MAX_NATIVE_ROWS as i64).map(task).collect());
    cut.insert(2, large);
    cut
}

#[tokio::test]
async fn task_limit_retains_a_bounded_partial_prefix_and_never_silently_truncates_to_empty() {
    let mut reader = reader(cut(Ok(vec![super::fixture::no_task()])));
    let captured = reader.capture_task_space().await.unwrap();
    assert!(captured.limited && captured.failure.is_none());
    assert_eq!(captured.snapshot.observations.len(), MAX_NATIVE_ROWS);
    assert_eq!(reader.query_count(), 7);
    assert_eq!(reader.session().calls[1].limit, 201);
}

/// The server names the tasks in no order, so the one that fills tempdb can be the one that didn't fit.
#[tokio::test]
async fn a_cut_list_begins_with_the_tasks_that_hold_much_and_names_each_task_once() {
    let mut reader = reader(cut(Ok(vec![task(500), task(3)])));
    let captured = reader.capture_task_space().await.unwrap();
    let tasks = captured.snapshot.observations.iter().map(|row| row.task.execution_context_id.as_str());
    let tasks: Vec<_> = tasks.collect();
    assert_eq!((captured.limited, tasks.len(), &tasks[..4]), (true, MAX_NATIVE_ROWS, &["500", "3", "0", "1"][..]));
    assert_eq!(tasks.iter().collect::<BTreeSet<_>>().len(), MAX_NATIVE_ROWS);
    let asked = &reader.session().calls[2];
    let gibibyte_in_pages = 131_072;
    assert!(
        matches!(asked.parameters[..], [SqlParameter::Integer(200), SqlParameter::Integer(pages)] if pages == gibibyte_in_pages)
    );
    assert!(asked.sql.contains(">=@P2") && !asked.sql.contains("ORDER BY") && !asked.sql.contains("GROUP BY"));
}

#[tokio::test]
async fn a_cut_list_stays_an_answer_if_only_the_question_about_the_large_tasks_fails() {
    let refused = || Err(refusal(ErrorCode::PermissionDenied, 300));
    let captured = reader(cut(refused())).capture_task_space().await.unwrap();
    assert_eq!((captured.limited, captured.snapshot.observations.len()), (true, MAX_NATIVE_ROWS));
    assert_eq!(captured.failure, Some(SourceFailure::missing(crate::rights::SERVER_STATE.named)));

    let stopped = Err(ReadError::Stopped(CollectionStop::TimedOut));
    let error = reader(cut(stopped)).capture_task_space().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
}

/// It could be from the server before a restart, or from another copy, and then its tasks aren't those of the list.
#[tokio::test]
async fn a_second_list_from_another_server_or_from_before_the_first_one_is_no_answer() {
    let after = async |change: (&'static str, Val)| {
        let captured = reader(cut(Ok(vec![replace(&task(500), &[change])]))).capture_task_space().await;
        captured.map(|captured| captured.snapshot.observations.len())
    };
    assert_eq!(after(("user_allocated_pages", Val::Int(131_072))).await.unwrap(), MAX_NATIVE_ROWS);
    for change in
        [("updateability", Val::Text("READ_ONLY".into())), ("observed_at", Val::Text("2020-01-01T05:59:59Z".into()))]
    {
        let name = change.0;
        let error = after(change).await.expect_err(name);
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{name}");
    }
}

/// Both statements see the same request, a moment apart.
#[tokio::test]
async fn a_request_that_went_on_after_a_cut_list_keeps_only_the_task_that_holds_much() {
    let next = replace(&task(500), &[("sql_handle", Val::Text("EF".repeat(64)))]);
    let mut answers = cut(Ok(vec![next]));
    assert!(answers.remove(4).is_ok(), "the request went on once more, so nobody asks for its text");
    let captured = reader(answers).capture_task_space().await.unwrap();
    let tasks: Vec<_> = captured.snapshot.observations.iter().map(|row| &*row.task.execution_context_id).collect();
    assert_eq!(tasks, ["500"]);
}

#[tokio::test]
async fn terminal_errors_do_not_trigger_later_check_enrichment_or_identity_queries() {
    for reason in [CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed, CollectionStop::ByteLimit] {
        for failed in [1, 2, 3, 4] {
            let mut sequence = replies(vec![task(0)]);
            sequence[failed] = Err(ReadError::Stopped(reason));
            let mut reader = reader(sequence);
            assert_eq!(CollectionStop::from_error(&reader.capture_task_space().await.err().unwrap()), reason);
            assert_eq!(reader.query_count(), failed as u32 + 1);
        }
    }
    // A used-up limit stays used up, so the checks after the text can't be sent either.
    for limit in 1..=5 {
        let mut reader = reader(replies(vec![task(0)])).map_fixture_session(|session| session.with_query_limit(limit));
        let error = reader.capture_task_space().await.err().unwrap();
        assert_eq!((CollectionStop::from_error(&error), reader.query_count()), (CollectionStop::QueryLimit, limit));
    }
}

/// The rule refuses an answer only if nothing of it can be used.
#[tokio::test]
async fn a_task_that_is_listed_twice_costs_only_itself() {
    let captured = reader(replies(vec![task(0), task(1), task(1)])).capture_task_space().await.unwrap();
    let left = captured.snapshot.observations.iter().map(|row| row.task.execution_context_id.as_str());
    assert_eq!(left.collect::<Vec<_>>(), ["0"]);
    assert_eq!(captured.unfit_rows, [UnfitRows { why: UnfitRow::ListedTwice, rows: 2 }]);
}

/// One of these tasks has a database that can't be, and the request of another was checked at a time that went backwards.
#[tokio::test]
async fn a_task_that_contradicts_itself_costs_only_itself_before_and_after_the_checks() {
    let of_session = |session: i64| {
        let own = [("session_id", Val::Int(session)), ("task_session_id", Val::Int(session))];
        replace(&task(0), &own)
    };
    let nowhere = replace(&task(1), &[("task_database_id", Val::Int(0))]);
    let checks = [participant(0, &of_session(42)), participant(1, &of_session(43))];
    let mut answers = replies(vec![of_session(42), nowhere, of_session(43)]);
    answers[2] = Ok(checks.to_vec());
    answers[3] = Ok(vec![details(0, "SELECT 1"), details(1, "SELECT 2")]);
    let backwards = replace(&checks[1], &[("observed_at", Val::Text("2020-01-01T05:59:59Z".into()))]);
    answers[4] = Ok(vec![checks[0].clone(), backwards]);
    let captured = reader(answers).capture_task_space().await.unwrap();
    let left = captured.snapshot.observations.iter().map(|row| row.task.session_id.as_str());
    assert_eq!(left.collect::<Vec<_>>(), ["42"]);
    assert_eq!(captured.unfit_rows, [UnfitRows { why: UnfitRow::Impossible, rows: 2 }]);
}

#[tokio::test]
async fn duplicate_task_tuples_and_changed_source_are_rejected() {
    assert!(reader(replies(vec![task(0), task(0)])).capture_task_space().await.is_err());
    let mut sequence = replies(vec![task(0)]);
    sequence[5] = Ok(vec![replace(&context(), &[("physical_incarnation", Val::Text("replacement".into()))])]);
    assert_eq!(
        CollectionStop::from_error(&reader(sequence).capture_task_space().await.err().unwrap()),
        CollectionStop::SourceChanged
    );
}

#[tokio::test]
async fn a_request_detail_permission_gap_retains_native_counts_but_malformed_evidence_fails() {
    let mut sequence = replies(vec![task(0)]);
    assert!(sequence.remove(3).is_ok()); // A failed before check admits no guarded SQL query.
    sequence[2] = Err(refusal(culprit_model::ErrorCode::PermissionDenied, 300));
    let captured = reader(sequence).capture_task_space().await.unwrap();
    assert_eq!(captured.failure, Some(culprit_model::SourceFailure::missing(crate::rights::STATE.named)));
    assert!(!captured.context_complete);
    let row = &captured.snapshot.observations[0];
    assert_eq!(row.user_allocated_pages, Some(Counter::new(9_223_372_036_854_775_807)));
    assert!(!row.request.as_ref().unwrap().statement.is_available());
    assert!(row.statement_identity.is_none());
    let mut sequence = replies(vec![task(0)]);
    sequence[2] = Ok(vec![]);
    let mut reader = reader(sequence);
    assert!(reader.capture_task_space().await.is_err());
    assert_eq!(reader.query_count(), 3, "malformed proof is not an optional permission gap");
}

/// The tasks are read once more after them, so the same server has to answer, and later than it gave the rows.
#[tokio::test]
async fn the_tasks_count_only_if_their_server_answers_again_after_them() {
    let another = replace(&context(), &[("physical_incarnation", Val::Text("another".into()))]);
    for (last, until, counts) in
        [(context(), None, true), (context(), Some("2100-01-01T00:00:00Z"), false), (another, None, false)]
    {
        let mut replies = replies(vec![task(0)]);
        replies.push(Ok(vec![last]));
        let mut reader = reader(replies);
        let captured = reader.capture_task_space().await.unwrap();
        let until = until.unwrap_or(&captured.snapshot.observed_until);
        let verified = reader.verify_task_space_context(&captured.context, until).await;
        assert_eq!(verified.unwrap_or(false), counts, "{until}");
    }
}
