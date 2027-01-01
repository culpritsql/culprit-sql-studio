//! Session 1 wants to change a table, and an idle session still has its definition.
use super::*;
use crate::reads::{
    Flavor, Recording,
    native::{
        activity::test_support::{in_transaction, polled, row, row_with, text},
        locks::metadata_context::tests::ticket,
    },
};

pub(in crate::reads::capture) fn waiter() -> Rec {
    let sql = "SELECT id FROM shop.items WHERE id=42";
    let blocked = [("state", "Waiting for table metadata lock".into()), ("seconds", 40u64.into())];
    row_with(1, "Query", true, &blocked).with_fields(&[
        ("info", Value::Null),
        ("sql_text", sql.into()),
        ("sql_text_bytes", (sql.len() as u64).into()),
    ])
}

pub(in crate::reads::capture) fn edge() -> Rec {
    Rec::from_values(vec![
        ("session", 1u64.into()),
        ("blocking", 2u64.into()),
        ("mode", "EXCLUSIVE".into()),
        ("resource", "TABLE".into()),
        ("object", "shop.items".into()),
        ("index_name", Value::Null),
        ("native_lock_id", Value::Null),
        ("native_engine", Value::Null),
        ("requesting_native_thread", 101u64.into()),
        ("blocking_native_thread", 102u64.into()),
        ("blocker_mode", "SHARED_WRITE".into()),
        ("blocker_status", "GRANTED".into()),
        ("blocker_state", Value::Null),
    ])
}

/// Both sessions, and what the server lists of their locks. The one in front began its transaction so long ago.
pub(super) fn a_queue_for_a_table(version: &'static str, open_ms: u64) -> Recording {
    let flavor = Flavor::of_version(version);
    let waits = || waiter().with_fields(&[("elapsed_ps", 120_000_000_000_000u64.into()), ("seconds", 120u64.into())]);
    let idle = || in_transaction(row(2, "Sleep", false), 421, open_ms, None);
    let lock = |session: u64, mode: &str, status: &str| {
        Rec::from_values(vec![
            ("listed", "YES".into()),
            ("session", session.into()),
            ("thread", (session + 100).into()),
            ("resource", "TABLE".into()),
            ("object", "shop.items".into()),
            ("mode", mode.into()),
            ("status", status.into()),
        ])
    };
    // Nobody waits for a row, so the answer has no session and only says how many do.
    let no_row = [("session", Value::Null), ("row_waits_now", 0u64.into()), ("row_waits_listed", 0u64.into())];
    let guard = Rec::from_values(vec![("kind", "guard".into()), ("observed_at", "".into())]);
    Recording::on(version)
        .gives(" AS lock_waiting_sessions", polled(vec![waits(), idle()]))
        .gives(
            crate::lock_capture::table_queues::sql(flavor, version),
            [lock(2, "SHARED_WRITE", "GRANTED"), lock(1, "EXCLUSIVE", "PENDING")],
        )
        .says(METADATA_INSTRUMENT_SQL, [[("enabled", "YES".into())]])
        .says(" AS blocking_transaction_id", [no_row])
        .gives("t.PROCESSLIST_ID=?", [waits()])
        .gives("t.PROCESSLIST_ID IN (", [waits(), idle()])
        .gives("e.THREAD_ID IN (", [text(2, 3, "UPDATE shop.items SET price = 2 WHERE name = 'value of a customer'")])
        .gives("'ticket'", [guard, ticket(1, 2, "SHARED_WRITE", "GRANTED"), ticket(2, 1, "EXCLUSIVE", "PENDING")])
        .gives(" AS blocker_status", [edge()])
}
