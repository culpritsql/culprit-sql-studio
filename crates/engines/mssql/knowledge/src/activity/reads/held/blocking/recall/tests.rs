use super::super::fixture::{asked, bound, lookup_of, owner, reader, replies, waiter};
use super::*;
use crate::activity::blocking::BlockingLookup;
use crate::activity::reads::held::fixture::without_statement;
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use crate::session::{ReadError, ReadResult};
use crate::sql_parameter::SqlParameter;
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_protocol::{
    CollectionBudget, CollectionStop, SourceShutdown,
    activity::{AnswerPart, MissingPart},
};

async fn asking_about(sessions: Vec<NativeRow>) -> BlockingLookup {
    let recorded = asked(sessions.clone()).await.iter().filter_map(RecordedWork::of).collect();
    BlockingLookup { recorded, ..lookup_of(sessions[0].clone()).await }
}

pub(crate) fn text(ordinal: i64, text: Option<&str>, module: Option<&str>, last_batch: Option<&str>) -> NativeRow {
    let shown = |text: Option<&str>| text.map_or(Val::Null, |text| Val::Text(text.into()));
    let held_back = if text.is_none() { Some("being-changed") } else { None };
    NativeRow::of(&[
        ("ordinal", Val::Int(ordinal)),
        ("missing", shown(held_back)),
        ("encrypted", Val::Null),
        ("bytes", text.map_or(Val::Null, |text| Val::Int(text.len() as i64 * 2))),
        ("payload", shown(text)),
        ("module_name", shown(module)),
        ("last_handle", shown(last_batch)),
        ("last_database", last_batch.map_or(Val::Null, |_| Val::Int(5))),
    ])
}

fn with_answers(
    mut replies: Vec<ReadResult<Vec<NativeRow>>>,
    texts: Vec<NativeRow>,
) -> Vec<ReadResult<Vec<NativeRow>>> {
    replies.push(Ok(texts));
    replies
}

/// The texts are the last thing that the read asks for.
fn wanted_by(reader: &ActivityReader<FakeRead>) -> &str {
    let SqlParameter::Text(asked) = &reader.session().calls.last().unwrap().parameters[0] else { panic!("handles") };
    asked
}

fn text_of(sql: &DefinitionPayload) -> &str {
    let DefinitionPayload::Available { text, .. } = sql else { panic!("{sql:?}") };
    text
}

fn about<'a>(answers: &'a [ChainAnswer], session: &str) -> &'a ChainAnswer {
    answers.iter().find(|answer| answer.key.session.id == session).unwrap()
}

#[tokio::test]
async fn a_chain_that_is_gone_still_brings_the_texts_of_what_the_poll_saw() {
    let lookup = asking_about(vec![waiter(), owner()]).await;
    let batch = "02".repeat(20);
    // The server keeps the last batch also if it was refused, as after error 207 for a value without quotes.
    let texts = vec![
        text(0, Some("SELECT * FROM dbo.orders WHERE id=42"), None, None),
        text(1, Some("UPDATE dbo.orders SET note='private',payer=Canary"), None, Some(&batch)),
    ];
    let mut current = reader(with_answers(replies(vec![], false, false), texts), CollectionBudget::default());
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(read.outcome.binding, FocusedRequestBinding::ParticipantMissing);
    assert!(read.frame.rows.is_empty());
    let waited = text_of(&about(&read.answers, "42").statement);
    assert!(waited.contains("dbo.orders") && !waited.contains("42"), "{waited}");
    let last = about(&read.answers, "55");
    assert!(!last.statement.is_available(), "a whole batch isn't the statement");
    let last = text_of(last.code.as_ref().and_then(RequestCode::batch).unwrap());
    assert!(last.contains("dbo.orders SET note='?',payer=…"), "{last}");
    assert_eq!(current.query_count(), 10, "one query more, whatever the number of sessions");
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

/// Whoever waits for the log rate blocks nobody. A look at all sessions would find nothing more, and it costs the most.
#[tokio::test]
async fn a_question_without_a_lock_reads_the_texts_and_no_session() {
    let lookup = BlockingLookup { waits_for_lock: false, ..asking_about(vec![waiter(), owner()]).await };
    let batch = "02".repeat(20);
    let texts = vec![
        text(0, Some("INSERT dbo.orders VALUES(42)"), None, None),
        text(1, Some("UPDATE dbo.orders SET note='private'"), None, Some(&batch)),
    ];
    // With no lock wait left, only the load check comes between the two server checks.
    let load = Ok(vec![crate::resources::reads::history::fixture::instance_pressure_row()]);
    let mut current = reader(
        with_answers([bound(), vec![load], bound()].into_iter().flatten().collect(), texts),
        CollectionBudget::default(),
    );
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(read.outcome.binding, FocusedRequestBinding::Matched);
    assert_eq!(read.outcome.membership, FocusedRequestMembership::NotObserved);
    assert!(read.frame.rows.is_empty() && read.missing.is_empty());
    assert!(text_of(&about(&read.answers, "42").statement).contains("dbo.orders"));
    assert!(about(&read.answers, "55").code.as_ref().and_then(RequestCode::batch).is_some());
    assert_eq!(current.query_count(), 8, "three that name the server, twice, the load, and one for all the texts");
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

/// The session is the right one, but it has gone on. Its new statement never stands in for the one that the poll saw.
#[tokio::test]
async fn a_statement_that_changed_since_the_poll_is_looked_up_by_the_name_that_the_poll_recorded() {
    let lookup = asking_about(vec![waiter()]).await;
    let goes_on = replace(&waiter(), &[("statement_start", Val::Int(2))]);
    let texts = vec![text(0, Some("SELECT 1 FROM dbo.first"), None, None)];
    let mut current = reader(with_answers(replies(vec![goes_on], false, false), texts), CollectionBudget::default());
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(read.outcome.binding, FocusedRequestBinding::ParticipantChanged);
    assert!(text_of(&read.answers[0].statement).contains("dbo.first"));
    let asked = wanted_by(&current);
    assert!(asked.contains("begin=\"0\"") && !asked.contains("begin=\"2\""), "{asked}");
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_text_that_the_sessions_still_show_is_not_read_twice() {
    let lookup = asking_about(vec![waiter()]).await;
    let mut current = reader(replies(vec![waiter(), owner()], true, true), CollectionBudget::default());
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert!(read.answers.is_empty());
    assert_eq!(current.query_count(), 11);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_procedure_that_is_being_changed_gives_its_name_and_says_why_it_has_no_text() {
    let procedure = replace(&waiter(), &[("sql_handle", Val::Text(format!("03000500E1A3B20E{}", "0".repeat(24))))]);
    for (session, asks_for_a_text) in [(procedure.clone(), true), (without_statement(&procedure), false)] {
        let lookup = asking_about(vec![session]).await;
        let texts = vec![text(0, None, Some("dbo.close_day"), None)];
        let mut current = reader(with_answers(replies(vec![], false, false), texts), CollectionBudget::default());
        let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        let [answer] = read.answers.as_slice() else { panic!("one session, one answer") };
        let reason = PayloadUnavailable::BeingChanged;
        assert_eq!(answer.statement, DefinitionPayload::Unavailable { reason });
        let Some(RequestCode { content: CodeContent::Module { name, .. }, .. }) = &answer.code else { panic!() };
        assert_eq!(name.as_deref(), Some("dbo.close_day"));
        assert!(answer.is_known());
        let asked = wanted_by(&current);
        assert_eq!(!asked.contains("largest=\"0\""), asks_for_a_text, "{asked}");
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_text_that_takes_too_long_costs_the_read_only_if_nobody_confirms_the_stop() {
    let lookup = asking_about(vec![waiter()]).await;
    for (stop, shutdown) in [
        (CollectionStop::TimedOut, SourceShutdown::Quiescent),
        (CollectionStop::CancellationUnconfirmed, SourceShutdown::Unconfirmed),
    ] {
        let mut values = replies(vec![], false, false);
        values.push(Err(ReadError::Stopped(stop)));
        let mut current = reader(values, CollectionBudget::default());
        current.fixture_session_mut().shutdown = shutdown;
        let read = current.capture_focused_blocking_with_profile(&lookup, None).await;
        assert_eq!(current.query_count(), 10);
        if stop == CollectionStop::TimedOut {
            let read = read.unwrap();
            assert_eq!(read.outcome.binding, FocusedRequestBinding::ParticipantMissing);
            let reason = PayloadUnavailable::NotInTime;
            assert_eq!(read.answers[0].statement, DefinitionPayload::Unavailable { reason });
            assert!(!read.answers[0].is_known());
        } else {
            assert_eq!(CollectionStop::from_error(&read.err().unwrap()), CollectionStop::CancellationUnconfirmed);
        }
    }
}

#[tokio::test]
async fn a_full_followup_can_verify_the_wait_without_repeating_a_saved_lookup() {
    let mut lookup = asking_about(vec![waiter(), owner()]).await;
    for recorded in &mut lookup.recorded {
        recorded.known = true;
    }
    let mut current = reader(replies(vec![waiter(), owner()], true, false), CollectionBudget::default());
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(read.outcome.binding, FocusedRequestBinding::Matched);
    assert_eq!(read.outcome.membership, FocusedRequestMembership::Observed);
    assert_eq!(read.frame.rows.len(), 2);
    assert!(read.answers.is_empty());
    assert!(current.session().calls.iter().all(|call| !call.sql.contains("dm_exec_sql_text(")));
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_saved_answer_does_not_hide_new_work_of_the_same_session() {
    let mut lookup = asking_about(vec![waiter()]).await;
    let known = &mut lookup.recorded[0];
    known.known = true;
    let mut record = crate::activity::reads::held::rows::record(&waiter()).unwrap().unwrap();
    assert!(known.already_known(&record));
    let original = record.facts.clone();
    record.facts.query_hash = Some("not-the-same-query".into());
    assert!(!known.already_known(&record));
    record.facts = original.clone();
    record.facts.statement_identity = None;
    assert!(!known.already_known(&record));
    record.facts = original;
    record.facts.key.session.generation = "another-session".into();
    assert!(!known.already_known(&record));
}

#[tokio::test]
async fn the_client_lookup_cannot_outgrow_its_page_or_its_row_count() {
    let lookup = asking_about(vec![waiter(), owner()]).await;
    let budget = CollectionBudget { page_rows: 1, ..CollectionBudget::default() };
    let mut limited = reader(Vec::new(), budget);
    let error = limited.read_client_texts(&lookup.recorded).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
    assert_eq!(limited.query_count(), 0);
    assert_eq!(limited.close().await, SourceShutdown::Quiescent);

    let budget = CollectionBudget { page_bytes: 14 * 1024, ..CollectionBudget::default() };
    let mut limited = reader(vec![Ok(Vec::new())], budget);
    limited.read_client_texts(&lookup.recorded).await.unwrap();
    // Two equal shares of 7 KiB, less 4 KiB metadata, each with room for UTF-8 expansion.
    assert_eq!(wanted_by(&limited).matches(r#"largest="1024""#).count(), 2);
    assert_eq!(limited.close().await, SourceShutdown::Quiescent);
}

fn before_text() -> Vec<ReadResult<Vec<NativeRow>>> {
    use crate::resources::reads::history::fixture::instance_pressure_row;
    let mut values = bound();
    values.push(Ok(vec![instance_pressure_row()]));
    values
}

#[tokio::test]
async fn cancelling_during_client_sql_keeps_no_proof_and_releases_the_held_reader() {
    use crate::activity::reads::held::telemetry::{HeldCapture, blocking_statements::StatementRequest};
    let lookup = asking_about(vec![waiter()]).await;
    let mut current = reader(Vec::new(), CollectionBudget::default());
    *current.fixture_session_mut() = FakeRead::new(before_text()).pause_on_query(5);
    let mut capture = HeldCapture::new(current, StatementRequest(lookup));
    tokio::select! {
        biased;
        _ = capture.observe() => panic!("the client SQL is still running"),
        _ = tokio::task::yield_now() => {}
    }
    assert_eq!(capture.session().calls.len(), 5);
    assert!(!capture.verify().await.unwrap());
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    assert_eq!(capture.session().closed, 1);
}

#[tokio::test]
async fn a_request_cannot_look_up_a_statement_recorded_in_another_database() {
    use crate::activity::reads::held::telemetry::{HeldRequest, blocking_statements::StatementRequest};
    let mut lookup = asking_about(vec![waiter()]).await;
    let Work::Statement(statement) = &mut lookup.recorded[0].work else { panic!("recorded statement") };
    statement.qualifiers.insert("database_id".into(), "843".into());
    let mut current = reader(bound(), CollectionBudget::default());
    let error = StatementRequest(lookup).observe(&mut current).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(current.query_count(), 3);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

fn another_waiter(hash: Val) -> NativeRow {
    replace(&waiter(), &[("session_id", Val::Int(43)), ("query_hash", hash)])
}

fn unavailable_statements() -> MissingPart {
    MissingPart { part: AnswerPart::Statements, reason: MissingReason::Refused { code: ErrorCode::Unsupported } }
}

#[tokio::test]
async fn conflicting_versions_leave_only_the_ambiguous_statements_unavailable() {
    for hash in [Val::Text("FEDCBA9876543210".into()), Val::Null] {
        let lookup = asking_about(vec![waiter(), another_waiter(hash), owner()]).await;
        let batch = "02".repeat(20);
        let texts = vec![text(0, Some("UPDATE dbo.orders SET note='private'"), None, Some(&batch))];
        let mut current = reader(with_answers(replies(vec![], false, false), texts), CollectionBudget::default());
        let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert_eq!(read.missing, [unavailable_statements()]);
        for id in ["42", "43"] {
            let answer = about(&read.answers, id);
            assert_eq!(
                answer.statement,
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::SourceUnavailable }
            );
            assert!(!answer.has_text());
        }
        assert!(about(&read.answers, "55").has_text());
        assert_eq!(wanted_by(&current).matches("<text ").count(), 1);
        assert_eq!(current.query_count(), 10);
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn one_recorded_version_still_shares_a_single_lookup() {
    let other = another_waiter(Val::Text("0123456789ABCDEF".into()));
    let lookup = asking_about(vec![waiter(), other]).await;
    let texts = vec![text(0, Some("SELECT * FROM dbo.orders"), None, None)];
    let mut current = reader(with_answers(replies(vec![], false, false), texts), CollectionBudget::default());
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert!(read.missing.is_empty());
    assert_eq!(wanted_by(&current).matches("<text ").count(), 1);
    for id in ["42", "43"] {
        assert!(text_of(&about(&read.answers, id).statement).contains("dbo.orders"));
    }
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_new_version_in_the_live_frame_cannot_supply_the_polls_statement() {
    let head = replace(
        &waiter(),
        &[
            ("session_id", Val::Int(55)),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
            ("wait_type", Val::Null),
            ("wait_ms", Val::Null),
            ("statement_start", Val::Int(2)),
        ],
    );
    let lookup = asking_about(vec![waiter(), head.clone()]).await;
    let changed = replace(&head, &[("query_hash", Val::Text("FEDCBA9876543210".into()))]);
    let mut current = reader(replies(vec![waiter(), changed], true, true), CollectionBudget::default());
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(read.outcome.binding, FocusedRequestBinding::Matched);
    assert_eq!(read.missing, [unavailable_statements()]);
    assert!(!wanted_by(&current).contains("begin=\"2\""));
    let live = read.frame.rows.iter().find(|row| row.key.session.id == "55").unwrap();
    let earlier = about(&read.answers, "55");
    assert_ne!(earlier.query_hash, live.query_hash);
    for sql in [&live.statement, &earlier.statement] {
        assert_eq!(*sql, DefinitionPayload::Unavailable { reason: PayloadUnavailable::SourceUnavailable });
    }
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_saved_version_still_prevents_an_ambiguous_client_or_history_lookup() {
    let mut lookup = asking_about(vec![waiter(), another_waiter(Val::Text("FEDCBA9876543210".into()))]).await;
    lookup.recorded[0].known = true;
    let mut current = reader(Vec::new(), CollectionBudget::default());
    let client = current.read_client_texts(&lookup.recorded).await.unwrap();
    assert_eq!(client.missing, [unavailable_statements()]);
    let (other, failed) = current.read_recorded_texts(&lookup.recorded).await.unwrap();
    assert_eq!(failed, Some(unavailable_statements().reason));
    assert_eq!(client.answers, other);
    let [only] = other.as_slice() else { panic!("only the unsaved version needs an answer") };
    assert!(!only.has_text());
    assert_eq!(current.query_count(), 0);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}
