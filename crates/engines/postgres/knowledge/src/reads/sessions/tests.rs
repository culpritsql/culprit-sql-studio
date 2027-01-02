use super::*;
use crate::reads::fixture_owner;
use culprit_protocol::SourcePartition;
use culprit_protocol::{
    CollectionStop,
    activity::{ActivityWaitOwner, MissingPart, MissingReason},
    text_query::Row,
};
use std::collections::VecDeque;

const BACKEND: &str = "2026-11-15T08:00:00.000001Z";
const REQUEST: &str = "2026-11-15T09:00:00.000002Z";
const AT: &str = "2026-11-15T10:00:00.000003Z";

#[derive(Default)]
struct Reader {
    replies: VecDeque<Result<Vec<Row>>>,
    calls: Vec<String>,
    replace_after: Option<usize>,
    bound_params: Vec<Vec<String>>,
}
#[async_trait::async_trait]
impl QueryRead for Reader {
    fn connection_generation(&self) -> Option<u64> {
        self.replace_after.map(|call| if self.calls.len() >= call { 2 } else { 1 })
    }

    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        self.calls.push(sql.into());
        self.replies.pop_front().expect("unexpected native action read")
    }
    async fn query_array_rows(&mut self, sql: &str, values: ArrayParameter, _: usize) -> Result<Vec<Row>> {
        self.calls.push(sql.into());
        if let ArrayParameter::Text(params) = values {
            self.bound_params.push(params);
        }
        self.replies.pop_front().expect("unexpected native action read")
    }
}
fn row(fields: &[(&str, Option<&str>)]) -> Row {
    Row::from_fields(fields.iter().map(|(key, value)| ((*key).into(), value.map(str::to_owned))))
}
fn metadata() -> Row {
    metadata_of("t")
}
/// Whether the login may see what the sessions of others do.
fn metadata_of(full_visibility: &str) -> Row {
    row(&[
        ("build", Some("PostgreSQL 18.0")),
        ("database_oid", Some("16384")),
        ("database", Some("shop")),
        ("version", Some("180000")),
        ("block_bytes", Some("8192")),
        ("standby", Some("f")),
        ("started_at", Some("2026-11-14T00:00:00Z")),
        ("observed_at", Some(AT)),
        ("full_visibility", Some(full_visibility)),
        ("replay_pause_requested_access", Some("f")),
        ("replay_pause_state_access", Some("f")),
        ("pgss_schema", None),
        ("pgss_columns", None),
        ("pgss_info", Some("f")),
    ])
}
fn member(address: &str) -> Row {
    row(&[
        ("address", Some(address)),
        ("port", Some("5432")),
        ("system_identifier", Some("42")),
        ("observed_at", Some(AT)),
    ])
}
fn activity(backend: &str, request: &str, application: &str) -> Row {
    row(&[
        ("observed_at", Some(AT)),
        ("pid", Some("42")),
        ("backend_type", Some("client backend")),
        ("backend_start", Some(backend)),
        ("query_start", Some(request)),
        ("database_oid", Some("16384")),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("application_name", Some(application)),
        ("elapsed_ms", Some("2000")),
    ])
}
const HOST: &str = "fixture.invalid";
const PORT: u16 = 5432;
async fn original() -> SessionActionTarget {
    let mut reader = Reader {
        replies: [
            Ok(vec![metadata()]),
            Ok(vec![member("127.0.0.1")]),
            Ok(vec![activity(BACKEND, REQUEST, "app")]),
            Ok(vec![metadata()]),
            Ok(vec![member("127.0.0.1")]),
        ]
        .into(),
        ..Default::default()
    };
    let meta = native::metadata::activity(&mut reader, HOST, PORT).await.unwrap();
    let before = Context::observe(&mut reader, &meta).await.unwrap().unwrap();
    let frame = native::activity::observe_rows(
        &mut reader,
        &native::activity::target_query(crate::backend_activity::view_columns(180_000), 42, "'client backend'", ""),
        &meta.database_oid_string(),
        &CollectionBudget::default(),
    )
    .await
    .unwrap();
    let context = before.recheck(&mut reader, HOST, PORT).await.unwrap().unwrap();
    actions::target(&context, frame.records[0].facts.as_ref().unwrap()).unwrap()
}
fn attempt(point: Row, address: &str, signalled: bool) -> Reader {
    Reader {
        replies: [
            Ok(vec![metadata()]),
            Ok(vec![member("127.0.0.1")]),
            Ok(vec![point]),
            Ok(vec![metadata()]),
            Ok(vec![member(address)]),
            Ok(vec![row(&[("signalled", Some(if signalled { "t" } else { "f" }))])]),
        ]
        .into(),
        ..Default::default()
    }
}
async fn act(reader: &mut Reader, target: &SessionActionTarget, action: SessionAction) -> Result<SessionActionOutcome> {
    interrupt_from(reader, HOST, PORT, target, action, &CollectionBudget::default()).await
}

#[tokio::test]
async fn original_native_generations_are_rechecked_and_success_only_acknowledges_the_signal() {
    let target = original().await;
    let mut reader = attempt(activity(BACKEND, REQUEST, "app"), "127.0.0.1", true);
    assert_eq!(act(&mut reader, &target, SessionAction::Cancel).await.unwrap(), SessionActionOutcome::SignalSent);
    assert_eq!(reader.calls.len(), 6);
    let sql = reader.calls.last().unwrap();
    assert!(sql.contains("pg_cancel_backend(a.pid)"));
    assert!(sql.contains("a.backend_start=") && sql.contains("a.query_start="));
    assert!(sql.contains("backend_type='client backend'") && sql.contains("a.pid<>pg_catalog.pg_backend_pid()"));
    assert_eq!(reader.bound_params, vec![vec!["42".to_owned(), BACKEND.to_owned(), REQUEST.to_owned()]]);
    assert!(reader.calls[2].contains("WHERE pid=42"));
}

#[tokio::test]
async fn backend_request_member_and_role_changes_never_signal_the_new_target() {
    let target = original().await;
    for (backend, request, address) in [
        ("2026-11-15T08:00:01.000000Z", REQUEST, "127.0.0.1"),
        (BACKEND, "2026-11-15T09:00:01Z", "127.0.0.1"),
        (BACKEND, REQUEST, "127.0.0.2"),
    ] {
        let mut reader = attempt(activity(backend, request, "app"), address, true);
        assert!(act(&mut reader, &target, SessionAction::Cancel).await.is_err());
        assert!(!reader.calls.iter().any(|sql| sql.contains("pg_cancel_backend")));
    }
    let mut target = target;
    target.context.database_writable = Some(false);
    let mut reader = attempt(activity(BACKEND, REQUEST, "app"), "127.0.0.1", true);
    assert!(act(&mut reader, &target, SessionAction::Cancel).await.is_err());
    assert_eq!(reader.calls.len(), 5);
}

#[tokio::test]
async fn termination_binds_the_session_even_after_its_request_changes() {
    let target = original().await;
    let mut reader = attempt(activity(BACKEND, "2026-11-15T09:00:01Z", "app"), "127.0.0.1", true);
    assert_eq!(act(&mut reader, &target, SessionAction::Terminate).await.unwrap(), SessionActionOutcome::SignalSent);
    let sql = reader.calls.last().unwrap();
    assert!(sql.contains("pg_terminate_backend") && !sql.contains("a.query_start="));
}

#[tokio::test]
async fn unknown_owner_self_and_native_false_are_explicit_failures() {
    let mut target = original().await;
    target.context.partition = SourcePartition::Target;
    let mut reader = Reader::default();
    assert!(act(&mut reader, &target, SessionAction::Cancel).await.is_err());
    assert!(reader.calls.is_empty());
    let target = original().await;
    let mut reader = attempt(activity(BACKEND, REQUEST, "culprit"), "127.0.0.1", true);
    assert!(act(&mut reader, &target, SessionAction::Cancel).await.is_err());
    assert_eq!(reader.calls.len(), 3);
    let mut reader = attempt(activity(BACKEND, REQUEST, "app"), "127.0.0.1", false);
    assert_eq!(
        act(&mut reader, &target, SessionAction::Cancel).await.unwrap_err().code,
        culprit_model::ErrorCode::QueryFailed
    );
}

#[test]
fn json_and_flat_native_timestamps_keep_the_same_microsecond_generation_without_rounding() {
    assert_eq!(crate::family::activity::generation_timestamp("2026-11-15T10:00:00.000001+02:00").unwrap(), BACKEND);
    assert_eq!(crate::family::activity::generation_timestamp(BACKEND).unwrap(), BACKEND);
    assert!(crate::family::activity::generation_timestamp("2026-11-15T08:00:00.000001001Z").is_err());
    assert!(crate::family::activity::generation_timestamp("not-a-native-time").is_err());
}

#[tokio::test]
async fn optional_identity_denial_withholds_actions_but_terminal_stops_still_propagate() {
    let mut reader = Reader { replies: vec![Ok(vec![metadata()])].into(), ..Default::default() };
    let metadata = native::metadata::activity(&mut reader, HOST, PORT).await.unwrap();
    for code in [culprit_model::ErrorCode::PermissionDenied, culprit_model::ErrorCode::Unsupported] {
        let mut reader = Reader { replies: vec![Err(Error::new(code, "fixture denied"))].into(), ..Default::default() };
        assert!(Context::observe(&mut reader, &metadata).await.unwrap().is_none());
        assert_eq!(reader.calls.len(), 1);
    }
    let mut reader = Reader { replies: vec![Err(CollectionStop::TimedOut.error())].into(), ..Default::default() };
    assert_eq!(
        CollectionStop::from_error(&Context::observe(&mut reader, &metadata).await.err().unwrap()),
        CollectionStop::TimedOut
    );
    assert_eq!(reader.calls.len(), 1);
}

#[tokio::test]
async fn source_offers_only_actions_supported_by_its_retained_native_rows() {
    let target = original().await;
    let record = native::activity::decode_row(activity(BACKEND, REQUEST, "app"), "16384").unwrap();
    let mut session = native::activity::project(&record);
    assert!(
        actions::offered(std::slice::from_ref(&session), culprit_model::Environment::Local, fixture_owner().spec())
            .is_empty()
    );
    session.action_target = Some(target);
    assert_eq!(
        actions::offered(std::slice::from_ref(&session), culprit_model::Environment::Local, fixture_owner().spec()),
        vec![SessionAction::Cancel, SessionAction::Terminate]
    );
    assert!(
        actions::offered(
            std::slice::from_ref(&session),
            culprit_model::Environment::Production,
            fixture_owner().spec()
        )
        .is_empty()
    );
    session.action_target.as_mut().unwrap().activity.request = None;
    assert_eq!(
        actions::offered(std::slice::from_ref(&session), culprit_model::Environment::Local, fixture_owner().spec()),
        vec![SessionAction::Terminate]
    );
}

/// The server gives the application's text and no command, so only a word of PostgreSQL's own becomes one.
#[test]
fn a_command_is_a_word_of_the_engine() {
    let mut record = native::activity::decode_row(activity(BACKEND, REQUEST, "app"), "16384").unwrap();
    for (sql, command) in [
        ("/* job 7 */ update orders set total = 4217", Some("UPDATE")),
        ("(SELECT 1)", Some("SELECT")),
        ("alice@example.com owes 4217", None),
        ("4217", None),
    ] {
        record.sql = Ok(sql.into());
        assert_eq!(native::activity::project(&record).command.as_deref(), command, "{sql}");
    }
}

#[tokio::test]
async fn an_out_of_range_native_pid_is_malformed_input_before_any_native_read() {
    let mut target = original().await;
    for id in ["0", "2147483648", "4294967296", "99999999999"] {
        target.activity.session.id = id.into();
        let mut reader = Reader::default();
        let error = act(&mut reader, &target, SessionAction::Cancel).await.unwrap_err();
        assert_eq!(error.code, culprit_model::ErrorCode::InvalidInput);
        assert_eq!(error.message, format!("'{id}' is not a pid"));
        assert!(reader.calls.is_empty());
    }
}

#[tokio::test]
async fn ambiguous_backend_matches_never_signal() {
    let target = original().await;
    let mut reader = attempt(activity(BACKEND, REQUEST, "app"), "127.0.0.1", true);
    reader.replies[2] = Ok(vec![activity(BACKEND, REQUEST, "app"), activity(BACKEND, REQUEST, "app")]);
    assert!(act(&mut reader, &target, SessionAction::Cancel).await.is_err());
    assert_eq!(reader.calls.len(), 3);
    assert!(reader.bound_params.is_empty());
}

#[test]
fn production_refuses_to_open_an_action_reader() {
    assert!(actions::action_budget(Environment::Production, ACTION_QUERIES).is_err());
    let budget = actions::action_budget(Environment::Local, ACTION_QUERIES).unwrap();
    assert_eq!(budget.max_queries, ACTION_QUERIES);
}

#[tokio::test]
async fn replacement_transport_invalidates_even_an_identical_backend_witness() {
    let target = original().await;
    let mut reader = attempt(activity(BACKEND, REQUEST, "app"), "127.0.0.1", true);
    let before_signal = reader.replies.len() - 1;
    reader.replace_after = Some(before_signal);
    assert!(act(&mut reader, &target, SessionAction::Cancel).await.is_err());
    assert_eq!(reader.calls.len(), before_signal);
    assert_eq!(reader.replies.len(), 1);
}

/// One of `all` sessions of the server, `waiting` of which wait for a lock.
fn one_of(pid: &str, waits: bool, all: &str, waiting: Option<&str>) -> Row {
    let wait = waits.then_some("Lock");
    let event = waits.then_some("transactionid");
    row(&[
        ("observed_at", Some(AT)),
        ("pid", Some(pid)),
        ("backend_type", Some("client backend")),
        ("backend_start", Some(BACKEND)),
        ("query_start", Some(REQUEST)),
        ("database_oid", Some("16384")),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("wait_event_type", wait),
        ("wait_event", event),
        ("elapsed_ms", Some("2000")),
        ("rows_in_scope", Some(all)),
        ("lock_waiting_rows", waiting),
    ])
}

/// A pool of 800 connections used to end the whole view with an error, just when somebody needs it.
#[tokio::test]
async fn a_view_of_more_sessions_than_fit_shows_the_most_useful_ones_and_counts_the_rest() {
    for (all, waiting, note, complete) in [
        ("2", Some("0"), None, true),
        ("800", Some("0"), Some("Shows 2 of this database's 800 sessions."), true),
        ("800", Some("1"), Some("Shows 2 of this database's 800 sessions."), false),
        ("800", None, Some("Shows 2 of this database's 800 sessions."), false),
    ] {
        let sessions = vec![one_of("42", false, all, waiting), one_of("43", false, all, waiting)];
        let mut reader =
            Reader { replies: [Ok(vec![metadata()]), Ok(sessions), Ok(vec![])].into(), ..Default::default() };
        let budget = CollectionBudget { max_snapshot_rows: 2, ..Default::default() };
        let live = live(&mut reader, HOST, PORT, fixture_owner(), Environment::Production, &budget).await.unwrap();
        assert_eq!(live.sessions.len(), 2, "{all} sessions");
        let said = live.notes.iter().map(|note| note.as_str()).collect::<Vec<_>>();
        assert_eq!(said.len(), usize::from(note.is_some()));
        assert!(note.is_none_or(|note| said[0].starts_with(note)), "{said:?}");
        assert_eq!(live.blocking_is_complete, complete, "{waiting:?} wait");
    }
}

/// Session 42 waits for session 43, and the server answers every question about it.
fn a_wait() -> Vec<Result<Vec<Row>>> {
    let blocker = [
        ("observed_at", Some(AT)),
        ("pid", Some("43")),
        ("backend_type", Some("client backend")),
        ("backend_start", Some(BACKEND)),
        ("query_start", Some(REQUEST)),
        ("database_oid", Some("16384")),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("blocking_waiters", Some("[42]")),
    ];
    vec![
        Ok(vec![metadata()]),
        Ok(vec![one_of("42", true, "2", Some("1")), one_of("43", false, "2", Some("1"))]),
        Ok(vec![row(&[("pid", Some("42")), ("owners", Some("[43]"))])]),
        Ok(vec![row(&blocker)]),
        Ok(vec![row(&[("pid", Some("42")), ("locktype", Some("relation")), ("object", Some("public.orders"))])]),
        Ok(vec![]),
    ]
}

/// The view used to fail as a whole, although the sessions were there.
#[tokio::test]
async fn sessions_stay_when_a_part_of_the_answer_about_them_does_not_come() {
    const WALK: usize = 2;
    const NAMES: usize = 4;
    const TEXTS: usize = 5;
    let late = || CollectionStop::TimedOut.error();
    let refused = || {
        use culprit_model::error::{DatabaseCode, DatabaseFailure};
        let code = culprit_model::ErrorCode::PermissionDenied;
        Error::database(code, DatabaseFailure::Other, DatabaseCode::sql_state("42501"))
    };
    let (gone, denied) =
        (MissingReason::NotInTime, MissingReason::Refused { code: culprit_model::ErrorCode::PermissionDenied });
    let part = |part, reason| MissingPart { part, reason };
    // Which question fails, how many are asked then, what is missing, whether it is known who waits for whom, and the
    // object that has a name.
    for (failing, error, asked, missing, is_complete, names) in [
        (WALK, late(), 3, vec![part(AnswerPart::Locks, gone), part(AnswerPart::Statements, gone)], false, 0),
        (WALK, refused(), 4, vec![part(AnswerPart::Locks, denied)], false, 0),
        (NAMES, late(), 5, vec![part(AnswerPart::ObjectName, gone), part(AnswerPart::Statements, gone)], true, 0),
        (NAMES, refused(), 6, vec![part(AnswerPart::ObjectName, denied)], true, 0),
        (TEXTS, late(), 6, vec![part(AnswerPart::Statements, gone)], true, 1),
        (TEXTS, refused(), 6, vec![part(AnswerPart::Statements, denied)], true, 1),
    ] {
        let mut replies = a_wait();
        replies[failing] = Err(error);
        if failing == WALK {
            // Nobody asks about the blockers of an answer that didn't come, nor about their locks.
            replies.drain(WALK + 1..TEXTS);
        }
        let mut reader = Reader { replies: replies.into(), ..Default::default() };
        let live = view(&mut reader, Environment::Production).await.unwrap();
        assert_eq!(live.sessions.len(), 2);
        assert_eq!((reader.calls.len(), &live.missing), (asked, &missing));
        assert_eq!((live.blocking_is_complete, live.locks.len()), (is_complete, names), "{missing:?}");
        let blocker = is_complete.then(|| live.sessions[1].id.clone());
        assert_eq!(live.sessions[0].blocked_by, blocker, "{missing:?}");
    }
    let mut reader = Reader { replies: a_wait().into(), ..Default::default() };
    assert!(view(&mut reader, Environment::Production).await.unwrap().missing.is_empty());
}

/// A live view has one line for each blocker, so the name that ends the transaction stands beside its number.
#[tokio::test]
async fn a_prepared_transaction_is_named_in_the_view_or_the_view_says_why_not() {
    let lock = |number: &str, xid: &str, gid: &str| {
        row(&[
            ("pid", Some("42")),
            ("wanted", Some("ShareLock")),
            ("granted", Some("RowExclusiveLock")),
            ("number", Some(number)),
            ("xid", Some(xid)),
            ("gid", Some(gid)),
        ])
    };
    let without = "A session here waits for a prepared transaction that has no name in this view. ";
    let ended = "It had ended before Culprit asked the server which one it was.";
    let several = "The server lists several that can have the lock, and nothing says which of them it is.";
    let late = MissingPart { part: AnswerPart::TransactionName, reason: MissingReason::NotInTime };
    let texts = MissingPart { part: AnswerPart::Statements, reason: MissingReason::NotInTime };
    for (answer, blocker, note, missing) in [
        (Ok(vec![lock("3/9", "1943", "it's order-7")]), "xid 1943 ('it''s order-7')", None, vec![]),
        (Ok(vec![]), "0", Some(ended), vec![]),
        (Ok(vec![lock("3/9", "1943", "a"), lock("3/9", "1950", "b")]), "0", Some(several), vec![]),
        (Err(CollectionStop::TimedOut.error()), "0", None, vec![late, texts]),
    ] {
        let mut replies = a_wait();
        replies[2] = Ok(vec![row(&[("pid", Some("42")), ("owners", Some("[0]"))])]);
        // No session has the process ID 0, so nobody looks for one.
        drop(replies.remove(3));
        replies.insert(4, answer);
        let mut reader = Reader { replies: replies.into(), ..Default::default() };
        let live = view(&mut reader, Environment::Production).await.unwrap();
        assert_eq!(live.sessions[0].blocked_by.as_deref(), Some(blocker));
        let owner = culprit_protocol::TransactionWaitOwner::Prepared;
        assert_eq!(live.unresolved_owners, [ActivityWaitOwner::Transaction { native_id: blocker.into(), owner }]);
        let notes: Vec<_> = live.notes.iter().map(|note| note.as_str().to_owned()).collect();
        assert_eq!(notes, note.map(|note| format!("{without}{note}")).into_iter().collect::<Vec<_>>());
        assert_eq!(live.missing, missing);
    }
}

#[tokio::test]
async fn an_answer_about_other_sessions_still_ends_the_view() {
    let mut replies = a_wait();
    replies[2] = Err(CollectionStop::SourceChanged.error());
    let error = view(&mut Reader { replies: replies.into(), ..Default::default() }, Environment::Production).await;
    assert_eq!(CollectionStop::from_error(&error.err().unwrap()), CollectionStop::SourceChanged);
}

/// Another connection doesn't have to be the same server, so nobody asks it whether these are still its sessions.
#[tokio::test]
async fn a_session_can_only_be_ended_from_a_view_that_checked_its_server_twice() {
    let member = || Ok(vec![member("127.0.0.1")]);
    let mut waiting = a_wait();
    waiting.truncate(2);
    waiting.insert(1, member());
    waiting.push(Err(CollectionStop::TimedOut.error()));
    let mut reader = Reader { replies: waiting.into(), ..Default::default() };
    let live = view(&mut reader, Environment::Local).await.unwrap();
    assert_eq!((live.sessions.len(), reader.calls.len()), (2, 4));
    assert!(live.session_actions.is_empty() && live.sessions.iter().all(|one| one.action_target.is_none()));
    assert_eq!(
        live.session_actions_note.as_deref(),
        Some(
            "Culprit lost the connection that read these sessions, so it can't confirm that they are still the same \
             and offers no way to cancel or end them. Refresh to try again."
        )
    );

    let calm = Ok(vec![one_of("42", false, "1", Some("0"))]);
    let replies = [Ok(vec![metadata()]), member(), calm, Ok(vec![metadata()]), member(), Ok(vec![])];
    let live = view(&mut Reader { replies: replies.into(), ..Default::default() }, Environment::Local).await.unwrap();
    assert_eq!(live.session_actions, [SessionAction::Cancel, SessionAction::Terminate]);
    assert_eq!(live.session_actions_note, None);
}

async fn view(reader: &mut Reader, environment: Environment) -> Result<LiveSessions> {
    live(reader, HOST, PORT, fixture_owner(), environment, &CollectionBudget::default()).await
}

#[test]
fn a_view_with_too_many_waits_says_which_part_of_the_blocking_it_shows() {
    let said = |asked, not_asked| {
        let status = culprit_protocol::activity::BlockingClosureStatus::LookupLimit;
        limited_walk(&native::activity::BlockingWalk { status, asked: (0..asked).collect(), not_asked, left_out: 0 })
            .as_str()
            .to_owned()
    };
    assert_eq!(
        said(64, 1_137),
        "Asked whom 64 of the 1201 waiting sessions wait for. The longest wait for each lock came first, and the others \
         usually stand behind it."
    );
    assert_eq!(said(1, 0), "A session here waits for more sessions than this view can show. It names 64 of them.");
}

/// What a login without `pg_read_all_stats` gets: only its own sessions, and of the others those in `hidden`.
async fn seen_by_a_limited_login(sessions: Vec<Row>, walk: Vec<Row>, hidden: Vec<Row>) -> LiveSessions {
    let login = row(&[("login", Some("Shop \"reader\""))]);
    let others = row(&[("hidden", Some("2"))]);
    let mut replies = vec![Ok(vec![metadata_of("f")]), Ok(vec![others]), Ok(vec![login]), Ok(sessions)];
    let locks = vec![row(&[("pid", Some("42")), ("locktype", Some("relation"))])];
    if !walk.is_empty() {
        replies.extend([Ok(walk), Ok(vec![]), Ok(locks)]);
    }
    replies.extend([Ok(hidden), Ok(vec![])]);
    let mut reader = Reader { replies: replies.into(), ..Default::default() };
    let live = view(&mut reader, Environment::Production).await.unwrap();
    assert!(reader.replies.is_empty(), "{:#?}", reader.calls);
    live
}

/// Somebody else's session, of which the server shows only whose it is.
fn hidden(pid: &str, user: &str, owners: Option<&str>, waiting: &str) -> Row {
    row(&[
        ("pid", Some(pid)),
        ("database", Some("shop")),
        ("username", Some(user)),
        ("application_name", Some("jobs")),
        ("state", None),
        ("wait_event_type", owners.map(|_| "Lock")),
        ("owners", owners),
        ("waiting", owners.map(|_| waiting)),
        ("elapsed_ms", owners.map(|_| "90000")),
        ("locktype", owners.map(|_| "relation")),
        ("object", owners.map(|_| "public.orders")),
    ])
}

/// The worst that Live can say is that nobody waits, when it couldn't look.
#[tokio::test]
async fn a_login_that_sees_only_its_own_sessions_never_says_that_nobody_waits() {
    let live = seen_by_a_limited_login(vec![one_of("42", false, "1", Some("0"))], vec![], vec![]).await;
    assert_eq!((live.sessions.len(), live.blocking_is_complete), (1, false));
    assert_eq!(
        live.unseen_sessions.as_ref().map(|note| note.as_str()),
        Some(
            "Culprit's login \"Shop \"\"reader\"\"\" can't see what up to 2 sessions of other logins do, because it lacks the \
             right pg_read_all_stats. Somebody who waits can be missing here. An administrator can change that: GRANT \
             pg_read_all_stats TO \"Shop \"\"reader\"\"\";"
        )
    );
    // With the right it sees everybody, and without it too if nobody else is there.
    let nobody_else = Ok(vec![row(&[("hidden", Some("0"))])]);
    for first in [vec![Ok(vec![metadata()])], vec![Ok(vec![metadata_of("f")]), nobody_else]] {
        let calm = first.into_iter().chain([Ok(vec![one_of("42", false, "1", Some("0"))]), Ok(vec![])]);
        let mut reader = Reader { replies: calm.collect(), ..Default::default() };
        let live = view(&mut reader, Environment::Production).await.unwrap();
        assert_eq!((live.unseen_sessions, live.blocking_is_complete), (None, true));
        assert!(reader.replies.is_empty(), "{:#?}", reader.calls);
    }
}

/// The server shows everybody who waits for whom, and whose sessions these are.
#[tokio::test]
async fn a_wait_between_sessions_of_others_has_their_names_and_its_length() {
    let names = |live: &LiveSessions| -> Vec<_> {
        let sessions = live.sessions.iter().map(|one| {
            let user = one.user.as_ref().map(|user| user.to_string()).unwrap_or_default();
            (one.id.clone(), user, one.state.clone(), one.blocked_by.clone(), one.wait_ms)
        });
        sessions.collect()
    };
    let one = |id: &str, user: &str, blocker: Option<&str>| {
        let wait_ms = blocker.map(|_| 90_000.0);
        (id.to_owned(), user.to_owned(), "unknown".to_owned(), blocker.map(str::to_owned), wait_ms)
    };
    let waits = |owners| vec![hidden("7", "billing", Some(owners), "1"), hidden("8", "payroll", None, "1")];
    let live = seen_by_a_limited_login(vec![], vec![], waits("[8]")).await;
    assert_eq!(names(&live), [one("7", "billing", Some("8")), one("8", "payroll", None)]);
    assert_eq!(live.unresolved_owners, []);
    assert_eq!(live.locks.iter().map(|lock| lock.object.as_deref()).collect::<Vec<_>>(), [Some("public.orders")]);
    assert_eq!(live.sessions[0].waiting_on_lock, Some(true));

    let prepared = culprit_protocol::TransactionWaitOwner::Prepared;
    let prepared = ActivityWaitOwner::Transaction { native_id: "0".into(), owner: prepared };
    let live = seen_by_a_limited_login(vec![], vec![], waits("[0]")).await;
    assert_eq!((names(&live)[0].3.as_deref(), live.unresolved_owners), (Some("0"), vec![prepared]));
    let live = seen_by_a_limited_login(vec![], vec![], waits("[0,8]")).await;
    assert_eq!((names(&live)[0].3.as_deref(), live.unresolved_owners), (Some("8"), vec![]));
}

/// A session of this login waits for one of another login. The server named it without saying what it does.
#[tokio::test]
async fn whoever_blocks_a_session_of_this_login_has_a_name() {
    let waiter = vec![one_of("42", true, "1", Some("1"))];
    let walk = vec![row(&[("pid", Some("42")), ("owners", Some("[43]"))])];
    let live = seen_by_a_limited_login(waiter.clone(), walk.clone(), vec![hidden("43", "payroll", None, "0")]).await;
    assert_eq!((live.sessions.len(), &live.unresolved_owners[..]), (2, &[][..]));
    assert_eq!(live.sessions[0].blocked_by.as_deref(), Some("43"));
    assert_eq!(live.sessions[1].user.as_ref().map(|user| user.to_string()).as_deref(), Some("payroll"));
    // It ended in between, and a session that is there already stays as it is.
    let live = seen_by_a_limited_login(waiter, walk, vec![hidden("42", "somebody", None, "0")]).await;
    assert_eq!((live.sessions.len(), live.sessions[0].state.as_str()), (1, "active"));
    assert_eq!(live.unresolved_owners, [ActivityWaitOwner::Session { id: "43".into(), generation: None }]);
}

#[tokio::test]
async fn a_view_with_too_many_hidden_waits_says_how_many_it_shows() {
    for (waiting, said) in [("64", None), ("65", Some("Asked whom 64 of the 65 waiting sessions wait for."))] {
        let live = seen_by_a_limited_login(vec![], vec![], vec![hidden("7", "billing", Some("[8]"), waiting)]).await;
        let notes: Vec<_> = live.notes.iter().map(|note| note.as_str().to_owned()).collect();
        assert_eq!(notes.len(), usize::from(said.is_some()), "{notes:?}");
        assert!(said.is_none_or(|said| notes[0].starts_with(said)), "{notes:?}");
    }
}
