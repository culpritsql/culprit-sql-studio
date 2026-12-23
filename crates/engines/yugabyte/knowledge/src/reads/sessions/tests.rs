use super::*;
use crate::reads::fixture::{BACKEND, NODE, NOW, REQUEST, Reader, probe, row};
use crate::reads::fixture_owner;

/// The waiter's own transaction, then the one it waits for.
const WAITING: &str = "3d2d9e10-555b-4ae2-a683-a8402505e418";
const HOLDING: &str = "3d2d9e10-555b-4ae2-a683-a8402505e419";

fn backend(pid: &str, transaction: &str) -> Row {
    row(&[
        ("observed_at", Some(NOW)),
        ("pid", Some(pid)),
        ("backend_type", Some("client backend")),
        ("backend_start", Some(BACKEND)),
        ("query_start", Some(REQUEST)),
        ("database_oid", Some("42")),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("live_state", Some("active")),
        ("transaction_id", Some(transaction)),
    ])
}

async fn read(backends: Vec<Row>) -> YsqlSessions {
    let lock = row(&[
        ("node", Some(NODE)),
        ("pid", Some("42")),
        ("transaction", Some(WAITING)),
        ("blocked_by", Some(&format!("{{{HOLDING}}}"))),
        ("mode", Some("{STRONG_WRITE}")),
        ("locktype", Some("row")),
        ("object", Some("public.orders")),
    ]);
    let replies = [
        vec![probe(&[])],
        vec![row(&[("node", Some(NODE))])],
        vec![row(&[("node", Some("t")), ("transaction_id", Some("t"))])],
        backends,
        vec![],
        vec![lock],
    ];
    let mut reader = Reader { replies: replies.into_iter().map(Ok).collect(), ..Default::default() };
    // A production connection offers no session actions, so the read asks only for what it shows.
    read_live(&mut reader, "fixture.invalid", 5433, fixture_owner(), Environment::Production).await.unwrap()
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
