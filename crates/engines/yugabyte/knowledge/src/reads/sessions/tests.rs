use super::*;
use crate::reads::fixture::{BACKEND, NODE, NOW, REQUEST, Reader, probe, row};
use crate::reads::fixture_owner;
use culprit_model::{
    error::{DatabaseCode, DatabaseFailure, Error, ErrorCode},
    plan::PayloadUnavailable,
};
use culprit_protocol::{
    CollectionStop,
    activity::{MissingPart, MissingReason},
};

/// The waiter's own transaction, then the one it waits for.
const WAITING: &str = "3d2d9e10-555b-4ae2-a683-a8402505e418";
const HOLDING: &str = "3d2d9e10-555b-4ae2-a683-a8402505e419";

fn backend(pid: &str, transaction: &str) -> Row {
    backend_that(pid, transaction, "active", None)
}

/// The server has room for 40 bytes of a statement here.
fn backend_that(pid: &str, transaction: &str, state: &str, sql: Option<&str>) -> Row {
    backend_with(pid, transaction, state, (sql, sql.map(|sql| sql.len().to_string()).as_deref()))
}

fn backend_with(pid: &str, transaction: &str, state: &str, (sql, bytes): (Option<&str>, Option<&str>)) -> Row {
    row(&[
        ("observed_at", Some(NOW)),
        ("pid", Some(pid)),
        ("backend_type", Some("client backend")),
        ("backend_start", Some(BACKEND)),
        ("query_start", Some(REQUEST)),
        ("database_oid", Some("42")),
        ("database", Some("shop")),
        ("state", Some(state)),
        ("live_state", Some(state)),
        ("live_query", sql),
        ("live_query_bytes", bytes),
        ("live_query_cut", bytes.map(|bytes| if bytes == "39" { "true" } else { "false" })),
        ("transaction_id", Some(transaction)),
    ])
}

async fn read(backends: Vec<Row>) -> YsqlSessions {
    read_with(backends, Ok(vec![lock()])).await.unwrap()
}

fn lock() -> Row {
    lock_of("1")
}

/// One of so many waits.
fn lock_of(all: &str) -> Row {
    row(&[
        ("all_rows", Some(all)),
        ("node", Some(NODE)),
        ("pid", Some("42")),
        ("transaction", Some(WAITING)),
        ("blocked_by", Some(&format!("{{{HOLDING}}}"))),
        ("mode", Some("{STRONG_WRITE}")),
        ("wait_ms", Some("5000")),
        ("locktype", Some("row")),
        ("object", Some("public.orders")),
    ])
}

async fn read_with(backends: Vec<Row>, locks: Result<Vec<Row>>) -> Result<YsqlSessions> {
    view(&mut Reader { replies: answers(backends, locks).into(), ..Default::default() }).await
}

fn answers(backends: Vec<Row>, locks: Result<Vec<Row>>) -> Vec<Result<Vec<Row>>> {
    let replies = [
        vec![probe(&[])],
        vec![row(&[("node", Some(NODE))])],
        vec![row(&[("node", Some("t")), ("transaction_id", Some("t"))])],
        backends,
        vec![],
    ];
    replies.into_iter().map(Ok).chain([locks]).collect()
}

/// A production connection offers no session actions, so the read asks only for what it shows.
async fn view(reader: &mut Reader) -> Result<YsqlSessions> {
    read_live(reader, "fixture.invalid", 5433, fixture_owner(), Environment::Production).await
}

#[tokio::test]
async fn a_lock_owner_without_a_session_is_a_transaction_and_not_an_invented_session() {
    let live = read(vec![backend("42", WAITING)]).await;
    let holding = HOLDING.replace('-', "");
    assert_eq!(live.sessions[0].blocked_by.as_ref(), Some(&holding));
    assert_eq!(
        live.unresolved_owners,
        [ActivityWaitOwner::Transaction { native_id: holding, owner: TransactionWaitOwner::Active }]
    );

    let live = read(vec![backend("42", WAITING), backend("43", HOLDING)]).await;
    assert_eq!(live.sessions[0].blocked_by.as_ref(), Some(&live.sessions[1].id));
    assert!(live.unresolved_owners.is_empty());
}

#[tokio::test]
async fn the_sql_of_a_session_that_runs_nothing_is_its_last_statement() {
    let sql = Some("UPDATE orders SET total = 0");
    let running = backend_that("42", WAITING, "active", sql);
    let idle = backend_that("43", HOLDING, "idle in transaction", sql);
    let live = read(vec![running, idle, backend("44", WAITING)]).await;
    let shown: Vec<_> = live.sessions.iter().map(|session| (session.sql_context, session.sql_unavailable)).collect();
    let ran = |context| (Some(context), None);
    assert_eq!(
        shown,
        [
            ran(SessionStatementContext::CurrentRequest),
            ran(SessionStatementContext::PreviousStatement),
            (None, Some(PayloadUnavailable::Missing))
        ]
    );
}

#[tokio::test]
async fn only_a_missing_right_is_told_as_one() {
    for (sql, bytes, reason) in [
        (Some("<insufficient privilege>"), "24", PayloadUnavailable::Restricted),
        (None, "9000000", PayloadUnavailable::Oversized),
        (Some(""), "0", PayloadUnavailable::Missing),
    ] {
        let live = read(vec![backend_with("42", WAITING, "active", (sql, Some(bytes)))]).await;
        assert_eq!(live.sessions[0].sql_unavailable, Some(reason));
    }
}

#[tokio::test]
async fn a_statement_that_the_server_has_cut_ends_with_an_ellipsis() {
    let sql = "UPDATE orders SET total = 0 WHERE id = ";
    let live = read(vec![backend_that("42", WAITING, "active", Some(sql))]).await;
    assert_eq!(live.sessions[0].sql, Some(format!("{sql}…")));
}

/// Each thing that a reader should know about the list is said once, however many rows it applies to.
#[tokio::test]
async fn a_note_about_several_rows_is_said_once() {
    let live = read(vec![backend("0", HOLDING), backend("0", HOLDING), backend("42", WAITING)]).await;
    let mut expected = [
        t!("provider.yugabyte.sessions.no_backend"),
        t!("provider.yugabyte.sessions.lock_limits"),
        t!("provider.yugabyte.sessions.node_scope", node = NODE),
    ];
    expected.sort();
    assert_eq!(live.notes.iter().map(|note| note.as_str()).collect::<Vec<_>>(), expected);
}

#[tokio::test]
async fn a_release_without_views_of_the_whole_cluster_says_that_nobody_can_switch_them_on() {
    let never = t!("provider.yugabyte.coverage.no_global_views");
    for (setting, told) in [(None, 1), (Some("f"), 0)] {
        let mut answers = answers(vec![backend("42", WAITING)], Ok(vec![lock()]));
        answers[0] = Ok(vec![probe(&[("global_views", setting)])]);
        let live = view(&mut Reader { replies: answers.into(), ..Default::default() }).await.unwrap();
        assert_eq!(live.notes.iter().filter(|note| note.as_str() == never).count(), told, "{setting:?}");
    }
}

/// The view used to fail as a whole if the server was too slow to list its locks.
#[tokio::test]
async fn sessions_stay_when_their_locks_do_not_come() {
    for (error, reason) in [
        (denied(), MissingReason::Refused { code: ErrorCode::PermissionDenied }),
        (CollectionStop::TimedOut.error(), MissingReason::NotInTime),
    ] {
        let mut replies = answers(vec![backend("42", WAITING)], Err(error));
        replies.push(Ok(vec![its_name()]));
        let live = view(&mut Reader { replies: replies.into(), ..Default::default() }).await.unwrap();
        assert_eq!((live.sessions.len(), live.locks.len()), (1, 0));
        assert_eq!(live.missing, [MissingPart { part: AnswerPart::Locks, reason }]);
    }
    assert!(read(vec![backend("42", WAITING)]).await.missing.is_empty());

    let stopped = CollectionStop::InvalidPage;
    let error = read_with(vec![backend("42", WAITING)], Err(stopped.error())).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), stopped);
}

/// The server only lists the locks of older transactions if this setting is refused. A session that ended with it isn't
/// asked for its locks any more.
#[tokio::test]
async fn young_locks_are_left_out_if_the_server_keeps_its_setting_and_a_lost_session_is_not_asked() {
    let refused = Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, DatabaseCode::sql_state("42704"));
    let mut replies = answers(vec![backend("42", WAITING)], Ok(vec![lock()]));
    let setting = replies.len() - 2;
    replies[setting] = Err(refused);
    let mut reader = Reader { replies: replies.into(), ..Default::default() };
    let live = view(&mut reader).await.unwrap();
    assert_eq!((live.locks.len(), live.missing.len()), (1, 0));
    let young = t!("provider.yugabyte.sessions.young_locks");
    assert!(live.notes.iter().any(|note| note.as_str() == young));

    let mut replies = answers(vec![backend("42", WAITING)], Ok(vec![lock()]));
    replies.truncate(setting);
    replies.push(Err(CollectionStop::TimedOut.error()));
    let mut reader = Reader { replies: replies.into(), ..Default::default() };
    let live = view(&mut reader).await.unwrap();
    assert_eq!(live.missing, [MissingPart { part: AnswerPart::Locks, reason: MissingReason::NotInTime }]);
}

#[tokio::test]
async fn only_a_notice_from_the_lock_read_marks_its_list_partial() {
    let replies = answers(vec![backend("42", WAITING)], Ok(vec![lock()]));
    let lock_read = replies.len();
    let partial = t!("provider.yugabyte.sessions.locks_partial");
    for (when, warned) in [(lock_read - 1, false), (lock_read, true)] {
        let mut reader = Reader { replies: replies.clone().into(), warns_with: Some(when), ..Reader::default() };
        let live = view(&mut reader).await.unwrap();
        assert_eq!(live.locks.len(), 1);
        assert_eq!(live.notes.iter().any(|note| note.as_str() == partial), warned);
    }
}

/// A crowd that waits can be larger than the list.
#[tokio::test]
async fn a_list_of_waits_that_was_cut_says_how_many_there_are() {
    let left_out = t!("provider.yugabyte.sessions.waits_left_out", shown = "1", all = "2345");
    for (all, told) in [("1", false), ("2345", true)] {
        let live = read_with(vec![backend("42", WAITING)], Ok(vec![lock_of(all)])).await.unwrap();
        assert_eq!(live.locks.len(), 1);
        assert_eq!(live.notes.iter().any(|note| note.as_str() == left_out), told, "{:?}", live.notes);
    }
}

/// Before 2026.1 a quiet node behind the connection manager has no sample that names it, and the one of this session does.
#[tokio::test]
async fn a_quiet_node_learns_its_name_from_the_session_that_asks() {
    let version = [("version", Some("PostgreSQL 15.12-YB-2025.2.9.1-b0 on x86_64"))];
    let (nameless, named) = (row(&[("node", None)]), row(&[("node", Some(NODE))]));
    let mut replies = vec![Ok(vec![probe(&version)]), Ok(vec![nameless.clone()]), Ok(vec![row(&[("pg_sleep", None)])])];
    let mut quiet = answers(vec![backend("42", WAITING)], Ok(vec![]));
    quiet[0] = Ok(vec![probe(&version)]);
    quiet[1] = Ok(vec![named]);
    replies.extend(quiet);
    let mut reader = Reader { replies: replies.into(), ..Default::default() };
    let live = view(&mut reader).await.unwrap();
    assert!(live.sessions[0].id.starts_with(NODE), "{}", live.sessions[0].id);
    assert_eq!(reader.calls.iter().filter(|sql| *sql == own_node::BE_SAMPLED).count(), 1);

    // Without it the sessions are still worth showing. But nothing follows a session that has ended.
    for (fault, shows) in [
        (Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, DatabaseCode::sql_state("42883")), true),
        (CollectionStop::TimedOut.error(), false),
    ] {
        let mut replies = vec![Ok(vec![probe(&version)]), Ok(vec![nameless.clone()]), Err(fault)];
        replies.extend(answers(vec![backend("42", WAITING)], Ok(vec![])).split_off(2));
        let mut reader = Reader { replies: replies.into(), ..Default::default() };
        assert_eq!(view(&mut reader).await.is_ok(), shows);
    }

    // A release with a function for it shows no more after a while.
    let mut replies = answers(vec![backend("42", WAITING)], Ok(vec![]));
    replies[1] = Ok(vec![nameless]);
    let mut reader = Reader { replies: replies.into(), ..Default::default() };
    view(&mut reader).await.unwrap();
    assert!(!reader.calls.iter().any(|sql| sql == own_node::BE_SAMPLED));
}

/// What the server shows a login without `pg_read_all_stats` of somebody else's session.
fn hidden(pid: &str, transaction: &str, (user, application): (&str, &str)) -> Row {
    row(&[
        ("observed_at", Some(NOW)),
        ("pid", Some(pid)),
        ("database_oid", Some("42")),
        ("database", Some("shop")),
        ("username", Some(user)),
        ("application_name", Some(application)),
        ("backend_type", None),
        ("backend_start", None),
        ("state", None),
        ("live_state", None),
        ("live_query", Some("<insufficient privilege>")),
        ("live_query_bytes", Some("24")),
        ("live_query_cut", Some("false")),
        ("transaction_id", Some(transaction)),
    ])
}

/// The answers to a login without `pg_read_all_stats`.
fn seen_by_a_limited_login(backends: Vec<Row>, locks: Result<Vec<Row>>) -> Vec<Result<Vec<Row>>> {
    let mut replies = answers(backends, locks);
    replies[0] = Ok(vec![probe(&[("all_stats", Some("f")), ("role_oid", Some("77"))])]);
    replies.insert(4, Ok(vec![its_name()]));
    replies
}

fn its_name() -> Row {
    row(&[("login", Some("The \"reader\""))])
}

fn denied() -> Error {
    Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Other, DatabaseCode::sql_state("42501"))
}

/// Otherwise an empty list looks as if nobody worked or waited, and nobody learns what to do about it.
#[tokio::test]
async fn a_login_that_may_not_see_others_reads_which_rights_it_lacks() {
    let mut replies = seen_by_a_limited_login(vec![hidden("42", WAITING, ("billing", "invoices"))], Err(denied()));
    replies.push(Ok(vec![its_name()]));
    let live = view(&mut Reader { replies: replies.into(), ..Default::default() }).await.unwrap();
    let said = live.unseen_sessions.unwrap();
    assert!(said.as_str().contains("GRANT pg_read_all_stats TO \"The \"\"reader\"\"\";"), "{said:?}");
    let locks = t!("provider.yugabyte.sessions.locks_denied", login = "\"The \"\"reader\"\"\"");
    assert!(locks.contains("GRANT yb_db_admin TO \"The \"\"reader\"\"\";"), "{locks}");
    assert!(live.notes.iter().any(|note| note.as_str() == locks), "{:?}", live.notes);
    assert!(live.sessions.is_empty(), "nothing says that this session does anything");

    // `pg_read_all_stats` alone shows the sessions, but not their locks.
    let mut replies = answers(vec![backend("42", WAITING)], Err(denied()));
    replies.push(Ok(vec![its_name()]));
    let live = view(&mut Reader { replies: replies.into(), ..Default::default() }).await.unwrap();
    assert_eq!((live.sessions.len(), live.unseen_sessions), (1, None));
    assert!(live.notes.iter().any(|note| note.as_str() == locks), "{:?}", live.notes);

    // Nobody else is there, so nobody is hidden.
    let mut replies = seen_by_a_limited_login(vec![backend("42", WAITING)], Ok(vec![lock()]));
    replies.remove(4).unwrap();
    let live = view(&mut Reader { replies: replies.into(), ..Default::default() }).await.unwrap();
    assert!(live.unseen_sessions.is_none() && live.notes.iter().all(|note| note.as_str() != locks), "{:?}", live.notes);
}

/// `yb_db_admin` shows the locks of everybody. Without `pg_read_all_stats` a wait between two others was dropped.
#[tokio::test]
async fn a_wait_between_two_hidden_sessions_has_the_names_of_both() {
    let waiter = hidden("42", WAITING, ("billing", "invoices"));
    let owner = hidden("43", HOLDING, ("payroll", "orders-api"));
    let bystander = hidden("44", "3d2d9e10-555b-4ae2-a683-a8402505e420", ("reports", "nightly"));
    let replies = seen_by_a_limited_login(vec![bystander, owner, waiter], Ok(vec![lock()]));
    let live = view(&mut Reader { replies: replies.into(), ..Default::default() }).await.unwrap();
    let shown: Vec<_> = live
        .sessions
        .iter()
        .map(|session| {
            let names = (session.user.as_deref().unwrap(), session.application.as_deref().unwrap());
            (names, session.state.as_str(), session.waiting_on_lock, session.wait_ms, session.blocked_by.as_ref())
        })
        .collect();
    assert_eq!(
        shown,
        [
            (("billing", "invoices"), UNKNOWN_SESSION_STATE, Some(true), Some(5000.0), Some(&live.sessions[1].id)),
            (("payroll", "orders-api"), UNKNOWN_SESSION_STATE, None, None, None),
        ]
    );
    assert_eq!((live.locks.len(), &live.locks[0].session), (1, &live.sessions[0].id));
}

/// A wait that the server lists is never dropped in silence, even if nothing says whose it is.
#[tokio::test]
async fn a_wait_whose_session_is_not_found_is_counted() {
    for (backends, count) in [(vec![backend("42", WAITING)], 0), (vec![backend("43", HOLDING)], 1)] {
        let live = read_with(backends, Ok(vec![lock(), lock()])).await.unwrap();
        let more = (count > 0).then(|| t!("provider.yugabyte.sessions.waits_without_a_session", count = count));
        let told: Vec<_> = live.notes.iter().map(|note| note.as_str()).filter(|note| note.contains("more")).collect();
        assert_eq!(told, more.as_deref().into_iter().collect::<Vec<_>>());
    }
}
