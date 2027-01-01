use super::fixture::{apart, buffer_resource, checked, checks_of, replies, task_row};
use super::*;
use crate::activity::reads::held::fixture::details;
use crate::activity::reads::held::page_targets::fixture::{
    CHECK_AFTER, FINAL_CONTEXT, HEADER_AFTER, HEADER_BEFORE, SQL_TEXT, context,
};
use crate::activity::reads::held::{ActivityReader, NativeStatement};
use crate::request_work::page_waits::{PageWaitAddress, PageWaitRelation, PageWaitRequestState, PageWaitResolution};
use crate::row::{lacks, names, replace};
use crate::session::ReadError;
use crate::session::scripted::{FakeRead, refusal};
use culprit_model::coverage::UnfitRow;
use culprit_model::i18n::Message;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::wait_resources::WaitResourceKind;
use culprit_model::{LocalizedText, SourceState, message};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};

#[tokio::test]
async fn parallel_task_waiters_are_preserved_while_their_coordinator_waits_elsewhere_and_sql_is_read_once() {
    let mut native = crate::activity::reads::held::page_targets::fixture::reader(replies(vec![
        task_row("0000000000000101", 1),
        task_row("0000000000000102", 2),
    ]));
    let capture = native.capture_page_wait_targets().await.unwrap();
    assert!(capture.snapshot.is_valid());
    assert_eq!(capture.snapshot.observations.len(), 2);
    assert_ne!(capture.snapshot.observations[0].key().unwrap(), capture.snapshot.observations[1].key().unwrap());
    for row in &capture.snapshot.observations {
        assert_eq!(row.request.wait.as_ref().unwrap().native_type.as_deref(), Some("CXCONSUMER"));
        assert!(row.request.wait.as_ref().unwrap().identified_resources.is_empty());
        assert_eq!(row.observed_wait().native_type, Some("PAGELATCH_EX"));
        assert_eq!(row.observed_wait().elapsed_ms, Some(culprit_model::Counter::new(9007199254740993)));
        assert_eq!(row.task_wait.as_ref().unwrap().blocking_session_id, Some(-4));
        assert_eq!(row.task_wait.as_ref().unwrap().blocking_task_address.as_deref(), Some("00000000AAAA0001"));
        assert_eq!(row.before_check.as_ref().unwrap().wait, PageWaitRelation::OriginalObserved);
        assert!(row.statement_identity.is_some());
        assert!(row.request.statement.is_available());
    }
    assert_eq!(native.query_count(), 10);
    assert_eq!(native.session().calls[SQL_TEXT].limit, 1, "parallel tasks share the exact request SQL payload read");
    assert_eq!(native.session().calls[HEADER_BEFORE].limit, 1);
    assert!(!format!("{:?}", capture.snapshot).contains("private-task-canary"));
    assert!(native.session().calls[1].sql.contains("task.request_id"));
    assert!(!native.session().calls[1].sql.contains("ORDER BY"));
    assert!(!native.session().calls[1].sql.contains("dm_exec_sql_text"));
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}

/// The list holds 64 rows. The tasks that have waited for long open an incident, so a cut list asks for them alone. That needs
/// no sort. Their wait begins at the moment of the second list.
#[tokio::test]
async fn the_tasks_that_have_waited_for_long_come_before_everybody_else() {
    const LATER: &str = "2020-01-01T06:00:00.500000000Z";
    let task = |number: usize| task_row(&format!("{:016X}", 0x100 + number), number as i64);
    let everybody: Vec<_> = (0..=MAX_PAGE_WAIT_OBSERVATIONS).map(task).collect();
    let waits_long = replace(&task(900), &[("observed_at", Val::Text(LATER.into()))]);
    let found = [std::slice::from_ref(&waits_long), &everybody[..MAX_PAGE_WAIT_OBSERVATIONS - 1]].concat();
    let mut answers = replies(found.clone());
    answers[1] = Ok(everybody);
    answers.insert(2, Ok(vec![waits_long.clone()]));
    let mut later = [CHECK_AFTER, FINAL_CONTEXT].map(|at| at + 1).to_vec();
    later.extend([3, HEADER_BEFORE + 1, HEADER_AFTER + 1]);
    for at in later {
        let rows = answers[at].as_ref().unwrap();
        answers[at] = Ok(rows.iter().map(|row| seen_at(row, LATER)).collect());
    }
    let mut native = crate::activity::reads::held::page_targets::fixture::reader(answers);
    let capture = native.capture_page_wait_targets().await.unwrap();
    assert!(capture.limited && capture.snapshot.is_valid());
    let first = &capture.snapshot.observations[0];
    assert_eq!(first.task_wait.as_ref().unwrap().execution_context_id, 900);
    assert_eq!(first.observed_from, LATER);
    assert_eq!(capture.snapshot.observations.len(), MAX_PAGE_WAIT_OBSERVATIONS);
    let [everybody, long] = [1, 2].map(|call| &native.session().calls[call]);
    assert_eq!(everybody.sql, long.sql, "one statement, so it has one plan");
    assert!(!everybody.sql.contains("ORDER BY"));
    let list = |shortest| {
        let limit = MAX_PAGE_WAIT_OBSERVATIONS as i64 + 1;
        [
            SqlParameter::Integer(limit),
            SqlParameter::NullText,
            SqlParameter::Integer(shortest),
            SqlParameter::Integer(1),
        ]
    };
    assert_eq!(everybody.parameters, list(0));
    assert_eq!(long.parameters, list(1_000));
}

/// The first list is true, whatever happens to the second one.
#[tokio::test]
async fn a_refused_question_about_long_waits_costs_only_itself() {
    let task = |number: usize| task_row(&format!("{:016X}", 0x100 + number), number as i64);
    let everybody: Vec<_> = (0..=MAX_PAGE_WAIT_OBSERVATIONS).map(task).collect();
    let mut answers = replies(everybody[..MAX_PAGE_WAIT_OBSERVATIONS].to_vec());
    answers[1] = Ok(everybody);
    answers.insert(2, Err(refusal(ErrorCode::Unsupported, 8_651)));
    let mut native = crate::activity::reads::held::page_targets::fixture::reader(answers);
    let capture = native.capture_page_wait_targets().await.unwrap();
    assert!(capture.limited);
    assert_eq!(capture.snapshot.observations.len(), MAX_PAGE_WAIT_OBSERVATIONS);
    let coverage = capture.into_population(None).unwrap().0.coverage().unwrap();
    assert_eq!(coverage.stopped, Some(CollectionStop::RowLimit));
    assert_eq!(coverage.error_code, Some(ErrorCode::Unsupported), "the coverage says that nobody could ask for them");
}

/// The second list only adds to the first one if both show the same server, one after the other.
#[tokio::test]
async fn two_lists_of_different_servers_or_in_the_wrong_order_are_no_answer() {
    let task = |number: usize| task_row(&format!("{:016X}", 0x100 + number), number as i64);
    let everybody: Vec<_> = (0..=MAX_PAGE_WAIT_OBSERVATIONS).map(task).collect();
    for changed in
        [("observed_at", Val::Text("2020-01-01T05:59:59Z".into())), ("updateability", Val::Text("READ_ONLY".into()))]
    {
        let long = replace(&task(900), std::slice::from_ref(&changed));
        let mut native = crate::activity::reads::held::page_targets::fixture::reader(vec![
            Ok(vec![context()]),
            Ok(everybody.clone()),
            Ok(vec![long]),
        ]);
        let error = native.capture_page_wait_targets().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{}", changed.0);
        assert_eq!(native.query_count(), 3);
    }
}

fn seen_at(row: &NativeRow, at: &str) -> NativeRow {
    if row.get("observed_at").is_some() { replace(row, &[("observed_at", Val::Text(at.into()))]) } else { row.clone() }
}

#[tokio::test]
async fn a_reused_or_ended_task_tuple_withholds_sql_association_but_retains_its_original_raw_wait() {
    for (field, value, relation) in [
        ("checked_task_address", Val::Null, PageWaitRelation::NoLongerObserved),
        ("checked_task_execution_context_id", Val::Int(99), PageWaitRelation::Unqualified),
        ("checked_task_resource", Val::Text("7:1:9999".into()), PageWaitRelation::Different),
        ("checked_task_resource", Val::Text(buffer_resource(9999, "0000000B96434108")), PageWaitRelation::Different),
        ("checked_task_wait_type", Val::Text("PAGELATCH_SH".into()), PageWaitRelation::Different),
        ("checked_task_wait_type", Val::Text("PAGEIOLATCH_EX".into()), PageWaitRelation::Different),
        (
            "checked_task_resource",
            Val::Text("7:1:4144 (unsupported diagnostic data)".into()),
            PageWaitRelation::Unqualified,
        ),
        ("checked_request_generation", Val::Text("2020-01-01T07:59:00".into()), PageWaitRelation::Unqualified),
    ] {
        let row = task_row("0000000000000101", 1);
        let mut replies = replies(vec![row.clone()]);
        replies[CHECK_AFTER] = Ok(apart(&[replace(&checked(0, &row), &[(field, value)])]));
        let capture = crate::activity::reads::held::page_targets::fixture::reader(replies)
            .capture_page_wait_targets()
            .await
            .unwrap();
        let page = &capture.snapshot.observations[0];
        assert_eq!(page.after_check.as_ref().unwrap().wait, relation);
        assert_eq!(page.task_wait.as_ref().unwrap().resource.native.id, "7:1:4144");
        assert_eq!(
            page.task_wait.as_ref().unwrap().wait_duration_ms,
            Some(culprit_model::Counter::new(9_007_199_254_740_993))
        );
        assert!(page.target.is_some(), "current page mapping is independent of an ended task");
        assert!(page.statement_identity.is_none());
        assert!(page.plan_identity.is_none());
        assert!(!page.request.statement.is_available());
    }
}

#[tokio::test]
async fn a_wait_is_gone_only_if_sql_server_was_asked_for_it_again() {
    for (listed, relation) in [(true, PageWaitRelation::NoLongerObserved), (false, PageWaitRelation::Unqualified)] {
        let row = task_row("0000000000000101", 1);
        let mut replies = replies(vec![row.clone()]);
        let looked = [
            ("checked_task_wait_type", Val::Null),
            ("checked_task_resource", Val::Null),
            ("waits_listed", Val::Bool(listed)),
        ];
        replies[CHECK_AFTER] = Ok(apart(&[replace(&checked(0, &row), &looked)]));
        let mut native = crate::activity::reads::held::page_targets::fixture::reader(replies);
        let capture = native.capture_page_wait_targets().await.unwrap();
        assert_eq!(capture.snapshot.observations[0].after_check.as_ref().unwrap().wait, relation, "{listed}");
    }
}

#[tokio::test]
async fn conflicting_statement_locators_on_one_request_are_not_borrowed_between_parallel_tasks() {
    for (field, changed) in [
        ("sql_handle", Val::Text("EF".repeat(64))),
        ("statement_start", Val::Int(8)),
        ("statement_end", Val::Int(12)),
        ("sql_handle", Val::Null),
    ] {
        let first = task_row("0000000000000101", 1);
        let second = replace(&task_row("0000000000000102", 2), &[(field, changed)]);
        let mut replies = replies(vec![first, second]);
        let _ = replies.remove(SQL_TEXT);
        let mut native = crate::activity::reads::held::page_targets::fixture::reader(replies);
        let capture = native.capture_page_wait_targets().await.unwrap();
        assert_eq!(capture.snapshot.observations.len(), 2);
        for row in &capture.snapshot.observations {
            for check in [&row.before_check, &row.after_check] {
                let check = check.as_ref().unwrap();
                assert_eq!(check.request, PageWaitRequestState::Unverified, "{field}");
                assert_eq!(check.wait, PageWaitRelation::Unqualified, "{field}");
            }
            assert!(row.request.statement_identity.is_none(), "{field}");
            assert!(row.statement_identity.is_none() && row.plan_identity.is_none(), "{field}");
            assert!(!row.request.statement.is_available(), "{field}");
            assert!(
                row.task_wait.is_some() && row.target.is_some(),
                "raw waits and independent mapping remain available"
            );
        }
        assert!(native.session().calls.iter().all(|call| !call.sql.contains("dm_exec_sql_text")));
        assert_eq!(native.query_count(), 9);
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
        assert_eq!(native.session().closed, 1);
    }
}

#[test]
fn conflicting_request_database_locators_invalidate_both_native_statement_representations() {
    let first = task_row("0000000000000101", 1);
    let second = replace(
        &task_row("0000000000000102", 2),
        &[
            ("request_database_id", Val::Int(8)),
            ("scope_basis", Val::Int(5)),
            ("session_database", Val::Text("other".into())),
        ],
    );
    let mut records = [first, second]
        .iter()
        .map(|row| crate::activity::reads::held::rows::record(row).unwrap().unwrap())
        .collect::<Vec<_>>();
    assert!(
        records.iter().all(|record| record.current_locator().is_some() && record.facts.statement_identity.is_some())
    );
    withhold_conflicting_locators(&mut records);
    for record in records {
        assert!(record.current_locator().is_none());
        assert!(record.facts.statement_identity.is_none());
        assert!(matches!(record.current_sql, NativeStatement::Unavailable(PayloadUnavailable::Missing)));
    }
}

#[tokio::test]
async fn unavailable_task_sql_preserves_the_native_payload_reason_instead_of_relabeling_it_missing() {
    let mut replies = replies(vec![task_row("0000000000000101", 1)]);
    replies[SQL_TEXT] = Ok(vec![replace(&details(0, ""), &[("bytes", Val::Int(200_000)), ("payload", Val::Null)])]);
    let capture =
        crate::activity::reads::held::page_targets::fixture::reader(replies).capture_page_wait_targets().await.unwrap();
    let row = &capture.snapshot.observations[0];
    assert!(matches!(row.request.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }));
    assert!(row.statement_identity.is_none());
    assert!(row.plan_identity.is_none());
    assert!(row.target.is_some());
}

/// Two of these four rows can't be true together, and one contradicts itself. The wait of the fourth is still followed to its
/// page, and the read says that it lacks the others.
#[tokio::test]
async fn a_task_row_that_cannot_be_true_costs_only_itself() {
    let (good, twice) = (task_row("0000000000000101", 1), task_row("0000000000000102", 2));
    let of_another = replace(&task_row("0000000000000103", 3), &[("task_request_id", Val::Int(8))]);
    let mut answers = replies(vec![good.clone()]);
    answers[1] = Ok(vec![twice.clone(), good, of_another, twice]);
    let mut native = crate::activity::reads::held::page_targets::fixture::reader(answers);
    let capture = native.capture_page_wait_targets().await.unwrap();
    let followed = &capture.snapshot.observations[0];
    assert_eq!(capture.snapshot.observations.len(), 1);
    assert_eq!(followed.task_wait.as_ref().unwrap().task_address, "0000000000000101");
    assert!(followed.target.is_some());
    let rows = |why, rows| UnfitRows { why, rows };
    assert_eq!(capture.unfit_rows, [rows(UnfitRow::ListedTwice, 2), rows(UnfitRow::Impossible, 1)]);
    let coverage = capture.into_population(None).unwrap().0.coverage().unwrap();
    assert!(!coverage.complete_scope && coverage.is_valid());
    assert_eq!(coverage.unfit_rows.len(), 2);
}

#[tokio::test]
async fn ambiguous_native_task_rows_or_mismatched_request_tuples_stop_before_any_header_lookup() {
    let original = task_row("0000000000000101", 1);
    for rows in
        [vec![original.clone(), original.clone()], vec![replace(&original, &[("task_request_id", Val::Int(8))])]]
    {
        let mut native = crate::activity::reads::held::page_targets::fixture::reader(vec![
            Ok(vec![crate::activity::reads::held::page_targets::fixture::context()]),
            Ok(rows),
        ]);
        let error = native.capture_page_wait_targets().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
        assert_eq!(native.query_count(), 2);
        assert!(native.session().calls.iter().all(|call| !call.sql.contains("sys.dm_db_page_info(")));
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn task_cancellation_limits_source_fences_and_unconfirmed_close_never_publish_fresh_rows() {
    for stop in
        [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::ByteLimit, CollectionStop::QueryLimit]
    {
        let mut native = crate::activity::reads::held::page_targets::fixture::reader(vec![
            Ok(vec![crate::activity::reads::held::page_targets::fixture::context()]),
            Ok(vec![task_row("0000000000000101", 1)]),
            Err(ReadError::Stopped(stop)),
        ]);
        let (snapshot, coverage) = crate::scan::areas::page_waits::collect_from(&mut native, false).await;
        assert!(snapshot.is_none());
        assert_eq!(native.query_count(), 3);
        assert_eq!(native.session().closed, 1);
        assert_eq!(coverage.outcomes()[0].state, SourceState::Unavailable);
    }
    let mut changed = replies(vec![task_row("0000000000000101", 1)]);
    changed[FINAL_CONTEXT] = Ok(vec![replace(
        &crate::activity::reads::held::page_targets::fixture::context(),
        &[("physical_incarnation", Val::Text("new-native-authority".into()))],
    )]);
    let error = crate::activity::reads::held::page_targets::fixture::reader(changed)
        .capture_page_wait_targets()
        .await
        .err()
        .unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    let mut io = FakeRead::new(replies(vec![task_row("0000000000000101", 1)]));
    io.shutdown = SourceShutdown::Unconfirmed;
    let mut native = crate::activity::reads::held::page_targets::fixture::reader_with_native(io);
    let (snapshot, _) = crate::scan::areas::page_waits::collect_from(&mut native, false).await;
    assert!(snapshot.is_none());
    assert_eq!(native.session().closed, 1);
}

#[tokio::test]
async fn a_shared_tempdb_task_target_never_uses_the_application_database_header_function() {
    let row = replace(&task_row("0000000000000101", 1), &[("task_resource_description", Val::Text("2:1:1".into()))]);
    let mut native = crate::activity::reads::held::page_targets::fixture::reader(vec![
        Ok(vec![crate::activity::reads::held::page_targets::fixture::context()]),
        Ok(vec![row]),
        Ok(vec![details(0, "SELECT 1")]),
        Ok(vec![crate::activity::reads::held::page_targets::fixture::context()]),
    ]);
    let capture = native.capture_page_wait_targets().await.unwrap();
    assert_eq!(capture.snapshot.observations[0].resolution, PageWaitResolution::OutsideDatabase);
    assert!(capture.snapshot.observations[0].target.is_none());
    assert_eq!(capture.snapshot.observations[0].resource.native.id, "2:1:1");
    assert_eq!(
        capture.snapshot.observations[0].observed_address,
        Some(PageWaitAddress { database_id: 2, file_id: 1, page_id: 1 })
    );
    assert_eq!(capture.snapshot.observations[0].request.database.as_deref(), Some("shop"));
    assert!(native.session().calls.iter().all(|call| !call.sql.contains("sys.dm_db_page_info(")));
    assert_eq!(native.query_count(), 4);
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unverified_task_visibility_keeps_readable_coordinators_and_empty_frames_explicitly_partial() {
    let coordinator = replace(
        &crate::activity::reads::held::page_targets::fixture::page_wait(42, "PAGELATCH_EX", "7:1:4144"),
        &[("task_visibility", Val::Bool(false))],
    );
    let mut native = crate::activity::reads::held::page_targets::fixture::reader(
        crate::activity::reads::held::page_targets::fixture::successful_replies(vec![coordinator]),
    );
    let captured = native.capture_page_wait_targets().await.unwrap();
    assert_eq!(captured.unread_tasks(), Some(UnreadTasks::RightMissing));
    assert_eq!(captured.snapshot.observations.len(), 1);
    assert!(captured.snapshot.observations[0].task_wait.is_none());
    assert!(captured.snapshot.observations[0].target.is_some());
    assert!(native.session().calls[1].sql.contains("IF @task_visibility=1"));
    assert!(!native.session().calls[2].sql.contains("sys.dm_os_waiting_tasks"));
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
    for present in [true, false] {
        let replies = if present {
            crate::activity::reads::held::page_targets::fixture::successful_replies(vec![replace(
                &crate::activity::reads::held::page_targets::fixture::page_wait(42, "PAGELATCH_EX", "7:1:4144"),
                &[("task_visibility", Val::Bool(false))],
            )])
        } else {
            let empty = replace(
                &crate::activity::reads::held::page_targets::fixture::context(),
                &[("task_visibility", Val::Bool(false))],
            );
            vec![
                Ok(vec![crate::activity::reads::held::page_targets::fixture::context()]),
                Ok(vec![empty]),
                Ok(vec![crate::activity::reads::held::page_targets::fixture::context()]),
            ]
        };
        let mut native = crate::activity::reads::held::page_targets::fixture::reader(replies);
        let (snapshot, coverage) = crate::scan::areas::page_waits::collect_from(&mut native, false).await;
        assert_eq!(snapshot.unwrap().observations.len(), usize::from(present));
        let outcome = &coverage.outcomes()[0];
        assert_eq!(outcome.state, SourceState::Partial);
        assert_eq!(
            outcome.reason.as_ref().and_then(LocalizedText::source).cloned(),
            Some(Message::paragraph(vec![
                message!("provider.mssql.page_wait_targets.partial"),
                message!("provider.mssql.page_wait_targets.task_visibility_unavailable"),
            ]))
        );
        assert_eq!(native.query_count(), if present { 10 } else { 3 });
        assert_eq!(native.session().closed, 1);
    }
}

/// The list of waiting tasks costs more and more processor time while hundreds wait for one lock.
#[tokio::test]
async fn while_many_wait_for_locks_requests_keep_their_pages_and_the_answer_says_that_tasks_are_missing() {
    use crate::activity::reads::held::page_targets::fixture;
    let unlisted = |row: &NativeRow| replace(row, &[("waits_listed", Val::Bool(false))]);
    let request = unlisted(&fixture::page_wait(42, "PAGELATCH_EX", "7:1:4144"));
    let replies = || fixture::successful_replies(vec![request.clone()]);
    let mut native = fixture::reader(replies());
    let captured = native.capture_page_wait_targets().await.unwrap();
    assert_eq!(captured.unread_tasks(), Some(UnreadTasks::ManyLockWaits));
    let [page] = &captured.snapshot.observations[..] else { panic!("the request's own wait") };
    assert!(page.task_wait.is_none() && page.target.is_some());

    let mut native = fixture::reader(replies());
    let (_, coverage) = crate::scan::areas::page_waits::collect_from(&mut native, false).await;
    let said = coverage.outcomes()[0].reason.as_ref().and_then(LocalizedText::source).cloned();
    let partial = message!("provider.mssql.page_wait_targets.partial");
    assert_eq!(said, Some(Message::paragraph(vec![partial, UnreadTasks::ManyLockWaits.message()])));

    let task = unlisted(&task_row("0000000000000101", 1));
    let mut native = fixture::reader(fixture::successful_replies(vec![task]));
    assert!(native.capture_page_wait_targets().await.is_err(), "a task that nobody listed");
}

#[tokio::test]
async fn task_population_sentinel_preserves_only_the_admitted_point_without_querying_overflow_requests() {
    let rows = vec![task_row("0000000000000101", 1), task_row("0000000000000102", 2)];
    let mut replies = replies(rows.clone());
    replies[2] = Ok(checks_of(&rows[..1]));
    replies[CHECK_AFTER] = Ok(checks_of(&rows[..1]));
    // The list was cut, and nobody has waited for long.
    replies.insert(2, Ok(vec![crate::activity::reads::held::page_targets::fixture::context()]));
    let io = FakeRead::new(replies);
    let mut native = ActivityReader::new(
        io,
        crate::activity::reads::held::ReadOptions {
            budget: CollectionBudget { max_snapshot_rows: 1, ..CollectionBudget::default() },
            identity: crate::activity::reads::held::IdentityDetail::AzureDatabase,
        },
        "fixture.invalid".into(),
        1433,
    );
    let capture = native.capture_page_wait_targets().await.unwrap();
    assert!(capture.limited);
    assert_eq!(capture.snapshot.observations.len(), 1);
    assert_eq!(capture.snapshot.observations[0].task_wait.as_ref().unwrap().execution_context_id, 1);
    assert_eq!(native.session().calls[1].limit, 2);
    assert_eq!(native.session().calls[3].limit, 2, "the request and its task");
    assert_eq!(native.session().calls[SQL_TEXT + 1].limit, 1);
}

#[tokio::test]
async fn changing_buffer_diagnostics_preserves_the_exact_task_page_and_original_raw_observation() {
    let original = buffer_resource(4144, "0000000B96434108");
    let current = buffer_resource(4144, "0000000B96434109");
    let row = replace(&task_row("0000000000000101", 1), &[("task_resource_description", Val::Text(original.clone()))]);
    let mut supplied = replies(vec![row.clone()]);
    supplied[CHECK_AFTER] = Ok(apart(&[replace(&checked(0, &row), &[("checked_task_resource", Val::Text(current))])]));
    let mut native = crate::activity::reads::held::page_targets::fixture::reader(supplied);
    let captured = native.capture_page_wait_targets().await.unwrap();
    let page = &captured.snapshot.observations[0];
    assert_eq!(page.before_check.as_ref().unwrap().wait, PageWaitRelation::OriginalObserved);
    assert_eq!(page.after_check.as_ref().unwrap().wait, PageWaitRelation::OriginalObserved);
    assert_eq!(page.task_wait.as_ref().unwrap().resource.native.id, original);
    assert_eq!(page.resource.native.id, original);
    assert_eq!(page.observed_address, Some(PageWaitAddress { database_id: 7, file_id: 1, page_id: 4144 }));
    assert!(page.statement_identity.is_some() && page.request.statement.is_available());
    assert!(page.target.is_some());
    assert_eq!(native.query_count(), 10);
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
    assert_eq!(native.session().closed, 1);
}

#[test]
fn unsupported_original_page_or_native_provenance_withholds_relation_instead_of_claiming_a_different_wait() {
    let row = task_row("0000000000000101", 1);
    let original = crate::activity::reads::held::rows::record(&row).unwrap().unwrap();
    let task = decode(&row, &crate::row::text(&row, "observed_at").unwrap()).unwrap().unwrap();
    let checked =
        crate::activity::reads::held::page_targets::participants::CheckedParticipant::with_its_task(&checked(0, &row))
            .unwrap();
    for defect in ["unknown-address", "unknown-diagnostics", "different-source", "extra-provenance", "different-kind"] {
        let mut unqualified = task.clone();
        match defect {
            "unknown-address" => unqualified.resource.native.id = "not-a-native-page-address".into(),
            "unknown-diagnostics" => unqualified.resource.native.id = "7:1:4144 (unsupported diagnostic data)".into(),
            "different-source" => {
                unqualified
                    .resource
                    .native
                    .qualifiers
                    .insert("source".into(), "sys.dm_exec_requests.wait_resource".into());
            }
            "extra-provenance" => {
                unqualified.resource.native.qualifiers.insert("other-reader".into(), "unverified".into());
            }
            _ => unqualified.resource.kind = WaitResourceKind::PageIo,
        }
        let recheck = checked.recheck(&original, &unqualified.resource, Some(&unqualified));
        assert_eq!(recheck.request, PageWaitRequestState::SameStatement, "{defect}");
        assert_eq!(recheck.wait, PageWaitRelation::Unqualified, "{defect}");
    }
}

#[tokio::test]
async fn one_population_cannot_choose_between_duplicate_task_slots_with_different_resource_diagnostics() {
    let original = task_row("0000000000000101", 1);
    for page in [4144, 9999] {
        let duplicate =
            replace(&original, &[("task_resource_description", Val::Text(buffer_resource(page, "0000000B96434108")))]);
        let mut native = crate::activity::reads::held::page_targets::fixture::reader(vec![
            Ok(vec![crate::activity::reads::held::page_targets::fixture::context()]),
            Ok(vec![original.clone(), duplicate]),
        ]);
        let error = native.capture_page_wait_targets().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
        assert_eq!(native.query_count(), 2);
        assert!(native.session().calls.iter().all(|call| !call.sql.contains("sys.dm_db_page_info(")));
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
        assert_eq!(native.session().closed, 1);
    }
}

/// It isn't in the answer, and the others are. The list is still a cut one if it's full without this task.
#[tokio::test]
async fn a_task_without_a_page_costs_only_itself() {
    let task = |number: usize| task_row(&format!("{:016X}", 0x100 + number), number as i64);
    let without_a_page = replace(&task(1), &[("task_resource_description", Val::Null)]);
    let mut answers = replies(vec![task(2)]);
    answers[1] = Ok(vec![without_a_page.clone(), task(2)]);
    let mut native = crate::activity::reads::held::page_targets::fixture::reader(answers);
    let capture = native.capture_page_wait_targets().await.unwrap();
    assert!(!capture.limited && capture.snapshot.is_valid());
    let [other] = capture.snapshot.observations.as_slice() else { panic!("{:?}", capture.snapshot) };
    assert_eq!(other.task_wait.as_ref().unwrap().execution_context_id, 2);

    let others: Vec<_> = (2..=MAX_PAGE_WAIT_OBSERVATIONS + 1).map(task).collect();
    let mut answers = replies(others.clone());
    answers[1] = Ok([vec![without_a_page], others].concat());
    // Nobody has waited for long.
    answers.insert(2, Ok(vec![context()]));
    let mut native = crate::activity::reads::held::page_targets::fixture::reader(answers);
    let capture = native.capture_page_wait_targets().await.unwrap();
    assert!(capture.limited);
    assert_eq!(capture.snapshot.observations.len(), MAX_PAGE_WAIT_OBSERVATIONS);
}

/// The read looks at every waiting request of the database, so one bad number of any of them must not end it.
#[tokio::test]
async fn a_number_that_can_not_be_right_costs_only_itself() {
    let bad = [("request_cpu_ms", Val::Int(-1)), ("task_wait_duration_ms", Val::Int(-1))];
    let rows = vec![replace(&task_row("0000000000000101", 1), &bad), task_row("0000000000000102", 2)];
    let mut native = crate::activity::reads::held::page_targets::fixture::reader(replies(rows));
    let capture = native.capture_page_wait_targets().await.unwrap();
    let (read, _) = capture.into_population(None).unwrap();
    let [first, second] = read.snapshot.observations.as_slice() else { panic!() };
    assert_eq!(first.request.request_counters.as_ref().unwrap().cpu_ms, None);
    assert_eq!(first.task_wait.as_ref().unwrap().wait_duration_ms, None);
    assert!(second.request.request_counters.as_ref().unwrap().cpu_ms.is_some());
    assert!(second.task_wait.as_ref().unwrap().wait_duration_ms.is_some());
    let coverage = read.coverage().unwrap();
    assert_eq!(coverage.unread_counts, [lacks("request_cpu_ms", 1), lacks("task_wait_duration_ms", 1)]);
    assert!(coverage.is_valid());

    let other_task = replace(&task_row("0000000000000101", 1), &[("task_blocking_session_id", Val::Int(1 << 40))]);
    let mut native = crate::activity::reads::held::page_targets::fixture::reader(replies(vec![other_task]));
    let refused = native.capture_page_wait_targets().await.err().unwrap();
    assert!(names(&refused, "task_blocking_session_id"), "{refused:?}");
}
