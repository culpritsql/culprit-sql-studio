use super::*;
use crate::reads::fixture::{BACKEND, NODE, NOW, REQUEST, Reader, probe, row};
use crate::reads::fixture_owner;
use culprit_protocol::CollectionStop;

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
    row(&[
        ("node", Some(NODE)),
        ("pid", Some("42")),
        ("transaction", Some(WAITING)),
        ("blocked_by", Some(&format!("{{{HOLDING}}}"))),
        ("mode", Some("{STRONG_WRITE}")),
        ("locktype", Some("row")),
        ("object", Some("public.orders")),
    ])
}

async fn read_with(backends: Vec<Row>, locks: Result<Vec<Row>>) -> Result<YsqlSessions> {
    let replies = [
        vec![probe(&[])],
        vec![row(&[("node", Some(NODE))])],
        vec![row(&[("node", Some("t")), ("transaction_id", Some("t"))])],
        backends,
        vec![],
    ];
    let mut reader = Reader { replies: replies.into_iter().map(Ok).chain([locks]).collect(), ..Default::default() };
    // A production connection offers no session actions, so the read asks only for what it shows.
    read_live(&mut reader, "fixture.invalid", 5433, fixture_owner(), Environment::Production).await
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
    for (sql, bytes, reason, is_hidden) in [
        (Some("<insufficient privilege>"), "24", PayloadUnavailable::Restricted, true),
        (None, "9000000", PayloadUnavailable::Oversized, false),
        (Some(""), "0", PayloadUnavailable::Missing, false),
    ] {
        let live = read(vec![backend_with("42", WAITING, "active", (sql, Some(bytes)))]).await;
        assert_eq!(live.sessions[0].sql_unavailable, Some(reason));
        let hidden = t!("provider.yugabyte.sessions.hidden");
        assert_eq!(live.notes.iter().any(|note| note.as_str() == hidden), is_hidden, "{reason:?}");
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
    let hidden = |pid, transaction| backend_that(pid, transaction, "active", Some("<insufficient privilege>"));
    let live = read(vec![hidden("0", HOLDING), hidden("0", HOLDING), hidden("42", WAITING)]).await;
    let mut expected = [
        t!("provider.yugabyte.sessions.no_backend"),
        t!("provider.yugabyte.sessions.hidden"),
        t!("provider.yugabyte.sessions.lock_limits"),
        t!("provider.yugabyte.sessions.node_scope", node = NODE),
    ];
    expected.sort();
    assert_eq!(live.notes.iter().map(|note| note.as_str()).collect::<Vec<_>>(), expected);
}

/// The sessions stay when the server refuses to list its locks. A read that was stopped has nothing to show.
#[tokio::test]
async fn locks_that_were_not_read_are_a_note_unless_the_whole_read_was_stopped() {
    let refused = read_with(vec![backend("42", WAITING)], Err(culprit_model::Error::invalid("refused"))).await.unwrap();
    assert_eq!((refused.sessions.len(), refused.locks.len()), (1, 0));
    let unavailable = t!("provider.yugabyte.sessions.locks_unavailable");
    assert!(refused.notes.iter().any(|note| note.as_str() == unavailable));

    let stopped = CollectionStop::InvalidPage;
    let error = read_with(vec![backend("42", WAITING)], Err(stopped.error())).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), stopped);
}
