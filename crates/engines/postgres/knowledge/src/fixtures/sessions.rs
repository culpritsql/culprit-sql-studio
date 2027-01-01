//! What a server answers about its sessions. Session 42 waits for a snapshot that session 43 holds, and a prepared
//! transaction is in its way, too.
use super::{
    cache_rows,
    scripted::{AT, BACKEND, REQUEST, one_answer},
};
use crate::family::scripted::{Answers, row};
use culprit_protocol::{declared_reads::test_support::CUSTOMER_VALUE, text_query::Row};

/// It has overflowed its subtransaction cache as well.
pub fn session(pid: &str, version: u32) -> Row {
    let waits = pid == "42";
    row(&[
        ("observed_at", Some(AT)),
        ("pid", Some(pid)),
        ("backend_type", Some("client backend")),
        ("backend_start", Some(BACKEND)),
        ("query_start", Some(REQUEST)),
        ("transaction_start", Some(REQUEST)),
        ("database_oid", Some("16384")),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("elapsed_ms", Some("60000")),
        ("transaction_ms", Some("60000")),
        ("wait_event_type", waits.then_some("Lock")),
        ("wait_event", waits.then_some("virtualxid")),
        ("lock_wait_ms", waits.then_some("60000")),
        ("owner_pid", Some(pid)),
        ("blockers", Some("2")),
        ("blocking_waiters", Some("[42]")),
        ("native_backend_id", Some(if waits { "7" } else { "8" })),
        ("native_cached_subxids", Some("64")),
        ("native_overflowed", Some("true")),
        ("native_slrus", Some(&if version >= 160_000 { cache_rows::slrus(version) } else { "[]".into() })),
    ])
}

/// The lock of the prepared transaction that session 42 waits for.
fn prepared_lock() -> Row {
    row(&[
        ("pid", Some("42")),
        ("wanted", Some("ShareLock")),
        ("waited", None),
        ("granted", Some("ExclusiveLock")),
        ("number", Some("-1/733")),
        ("xid", Some("733")),
        ("gid", Some("order-17")),
    ])
}

/// What session 42 waits for, and that session 43 holds it. The server says it from 14 on.
pub fn snapshot_lock(at: &str, complete: bool) -> Row {
    let owners = serde_json::json!([{
        "pid":"43","actor_matches":true,"single_backend":true,"granted":[],"waiting":[],"active":true,
        "wait_event_type":null,"wait_event":null
    }]);
    row(&[
        ("pid", Some("42")),
        ("observed_at", Some(at)),
        ("waiter_matches", Some("true")),
        ("single_backend", Some("true")),
        ("actor_rows", Some("2")),
        ("snapshot_rows", Some("2")),
        ("blockers_complete", Some(if complete { "true" } else { "false" })),
        ("locktype", Some("virtualxid")),
        ("mode", Some("ShareLock")),
        ("elapsed_ms", Some("60000")),
        ("owners", Some(&owners.to_string())),
    ])
}

fn text(pid: &str, sql: &str) -> Row {
    let bytes = sql.len().to_string();
    row(&[("pid", Some(pid)), ("query", Some(sql)), ("query_bytes", Some(&bytes)), ("query_cut", Some("false"))])
}

/// A statement with a value of the customer in it.
pub fn update() -> String {
    format!("UPDATE orders SET note = '{CUSTOMER_VALUE}' WHERE id = 7")
}

fn prepared() -> Answers {
    Answers::default().to(["pg_catalog.pg_prepared_xacts"], [prepared_lock()])
}

/// Session 42 by itself, for a read that is about its request.
pub fn selected(version: u32) -> Answers {
    Answers::default().to(["pg_catalog.pg_stat_activity WHERE pid="], [session("42", version)])
}

/// The same, with the text of its statement.
pub fn selected_with_text(version: u32, sql: &str) -> Answers {
    selected(version).to(["AS query_bytes"], [text("42", sql)])
}

/// All sessions, and whom they wait for.
pub fn poll(version: u32) -> Answers {
    // No session has the prepared transaction, so of its row only this is known.
    let prepared_one = row(&[
        ("observed_at", Some(AT)),
        ("owner_pid", Some("0")),
        ("blockers", Some("2")),
        ("blocking_waiters", Some("[42]")),
    ]);
    Answers::default()
        .to(["count(*) OVER () AS blockers FROM ranked"], one_answer(&[session("43", version), prepared_one]))
        .or(prepared())
        .to(["AND backend_type IN ('client backend')"], [session("42", version)])
}

/// Session 42 and everybody in its way.
pub fn blocking(version: u32) -> Answers {
    let owners = row(&[("pid", Some("42")), ("owners", Some("[0,43]"))]);
    let texts = [text("42", &update()), text("43", "SELECT pg_sleep(600)")];
    Answers::default()
        .to(["AS owners FROM targets t"], [owners])
        .to(["array_agg(DISTINCT waiter_pid)"], [session("43", version)])
        .or(prepared())
        .to(["relevant_locks AS MATERIALIZED"], [snapshot_lock(AT, true)])
        .to(["FROM pg_catalog.pg_stat_progress_create_index"], [])
        .or(selected(version))
        .to(["AS query_bytes"], texts)
}
