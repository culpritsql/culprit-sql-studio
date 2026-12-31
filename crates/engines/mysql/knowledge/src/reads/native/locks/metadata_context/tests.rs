use super::*;
#[cfg(test)]
use crate::{
    names::stored,
    reads::{Flavor, testing::Read},
};
#[cfg(test)]
use culprit_protocol::CollectionStop;
pub fn ticket(address: u64, session: u64, mode: &str, status: &str) -> Rec {
    Rec::from_values(vec![
        ("kind", "ticket".into()),
        ("ticket_address", address.into()),
        ("object_type", "TABLE".into()),
        ("object_schema", "shop".into()),
        ("object_name", "items".into()),
        ("lock_type", mode.into()),
        ("lock_duration", "TRANSACTION".into()),
        ("lock_status", status.into()),
        ("owner_thread_id", (session + 100).into()),
        ("owner_process_id", session.into()),
        ("owner_event_id", 8u64.into()),
        ("transaction_event_id", 2u64.into()),
        ("transaction_timer_start", 9000u64.into()),
        ("transaction_end_event_id", Value::Null),
        ("transaction_state", "ACTIVE".into()),
    ])
}
pub fn endpoint(at: &str) -> Vec<Rec> {
    vec![
        Rec::from_values(vec![("kind", "guard".into()), ("observed_at", at.into())]),
        ticket(1, 1, "SHARED_READ", "PENDING"),
        ticket(2, 3, "EXCLUSIVE", "PENDING"),
        ticket(3, 2, "SHARED_READ", "GRANTED"),
    ]
}
#[cfg(test)]
#[test]
fn one_selected_endpoint_keeps_requesting_event_distinct_and_preserves_native_nulls_and_unknowns() {
    crate::reads::testing::complete(async {
        let mut rows = endpoint("2020-01-01T06:00:01.150000Z");
        rows[3] = rows[3].with_fields(&[]).with_fields(&[
            ("owner_event_id", Value::Null),
            ("transaction_timer_start", Value::Null),
            ("lock_status", "CONVERT".into()),
        ]);
        let mut reader = Read::with(vec![Ok(rows)]).with_native_phases();
        let result = read(&mut reader, stored(Flavor::Mysql, "shop"), 101, 63).await.unwrap();
        assert_eq!(result.rows, 3);
        assert!(result.complete());
        assert_eq!(result.tickets[0].owner_event_id.as_deref(), Some("8"));
        assert_eq!(result.tickets[2].owner_event_id, None);
        assert_eq!(result.tickets[2].transaction.as_ref().unwrap().timer_start, None);
        assert_eq!(result.tickets[2].status, "CONVERT");
        assert_eq!(reader.queries[0].1, vec![Value::UInt(101), Value::from("shop")]);
        assert_eq!(reader.queries[0].2, 65);
    });
}
#[cfg(test)]
#[test]
fn duplicate_tickets_missing_guard_and_excess_prefix_cannot_be_accepted_as_a_complete_endpoint() {
    crate::reads::testing::complete(async {
        for defect in ["duplicate", "guard", "excess"] {
            let mut rows = endpoint("2020-01-01T06:00:01.150000Z");
            match defect {
                "duplicate" => rows[2] = rows[1].with_fields(&[]),
                "guard" => {
                    rows.remove(0);
                }
                _ => rows.push(ticket(4, 4, "SHARED_READ", "GRANTED")),
            }
            let mut reader = Read::with(vec![Ok(rows)]);
            assert_eq!(
                CollectionStop::from_error(
                    &read(&mut reader, stored(Flavor::Mysql, "shop"), 101, 2).await.err().unwrap()
                ),
                CollectionStop::InvalidPage,
                "{defect}"
            );
        }
        let mut reader = Read::with(vec![Ok(endpoint("2020-01-01T06:00:01.150000Z"))]);
        let prefix = read(&mut reader, stored(Flavor::Mysql, "shop"), 101, 2).await.unwrap();
        assert!(!prefix.complete());
        assert_eq!(prefix.rows, 3);
        assert_eq!(prefix.tickets.len(), 2);
    });
}
#[cfg(test)]
#[test]
fn selected_query_never_joins_an_owner_event_to_current_sql_or_invents_a_pending_blocker() {
    let sql = ticket_query(63);
    assert_eq!(sql.matches("performance_schema.metadata_locks").count(), 2);
    assert_eq!(sql.matches("events_transactions_current").count(), 1);
    assert!(sql.contains("p.OWNER_THREAD_ID=?"));
    assert!(sql.contains("p.OBJECT_SCHEMA=CAST(? AS BINARY)"));
    assert!(sql.contains("LIMIT 64"));
    assert!(!sql.contains("events_statements_history"));
    assert!(!sql.contains("OWNER_EVENT_ID="));
    assert!(!sql.contains("sys.schema_table_lock_waits"));
    assert!(!sql.contains("TRX_ID"));
    assert!(!sql.contains("SQL_TEXT"));
}

/// What MySQL 8.4 answered in a measuring run: the thread, the session, the mode, the status, the event that took the lock
/// and the latest transaction with its number, its start, its end and its state.
#[cfg(test)]
type Recorded = (u64, u64, &'static str, &'static str, u64, Option<(u64, u64, u64, &'static str)>);

/// Session 1452 had locked the table, and four others waited for it.
///
/// Thread 1493 shows a transaction with the number 0 that began 75 seconds before its session. It ended with event 20,
/// and the session itself was only at its second one.
#[cfg(test)]
const LOCKED_ON_MYSQL_8_4: [Recorded; 5] = [
    (1489, 1452, "SHARED_NO_READ_WRITE", "GRANTED", 4, Some((4, 161_290_804_472_000, 4, "COMMITTED"))),
    (1494, 1455, "SHARED_READ", "PENDING", 2, None),
    (1493, 1457, "SHARED_READ", "PENDING", 2, Some((0, 85_987_525_754_000, 20, "COMMITTED"))),
    (1492, 1458, "SHARED_READ", "PENDING", 2, None),
    (1495, 1456, "SHARED_READ", "PENDING", 2, None),
];

#[cfg(test)]
fn recorded_on_mysql_8_4() -> Vec<Rec> {
    let guard = Rec::from_values(vec![("kind", "guard".into()), ("observed_at", "2026-12-30T14:49:42.150083Z".into())]);
    let tickets = LOCKED_ON_MYSQL_8_4.into_iter().zip(1_970_324_872_626_355u64..);
    let tickets = tickets.map(|((thread, session, mode, status, event, transaction), address)| {
        let (number, start, end, state) = match transaction {
            Some((number, start, end, state)) => (number.into(), start.into(), end.into(), state.into()),
            None => (Value::Null, Value::Null, Value::Null, Value::Null),
        };
        ticket(address, session, mode, status).with_fields(&[
            ("object_schema", "measured".into()),
            ("object_name", "t_1".into()),
            ("owner_thread_id", thread.into()),
            ("owner_event_id", event.into()),
            ("transaction_event_id", number),
            ("transaction_timer_start", start),
            ("transaction_end_event_id", end),
            ("transaction_state", state),
        ])
    });
    std::iter::once(guard).chain(tickets).collect()
}

#[cfg(test)]
fn holders(read: &crate::metadata_locks::TicketSnapshot) -> Vec<&str> {
    let granted = read.tickets.iter().filter(|ticket| ticket.status == "GRANTED");
    granted.filter_map(|ticket| ticket.owner_process_id.as_deref()).collect()
}

/// Without this, a new session that waits takes away the answer who has the lock.
#[cfg(test)]
#[test]
fn a_transaction_that_an_ended_session_left_behind_belongs_to_nobody_who_waits() {
    let read = decode_tickets(&recorded_on_mysql_8_4(), 63).unwrap();
    assert_eq!((holders(&read), read.tickets.len(), read.unread), (vec!["1452"], 5, 0));
    let transactions: Vec<_> = read.tickets.iter().map(|ticket| ticket.transaction.is_some()).collect();
    assert_eq!(transactions, [true, false, false, false, false]);
}

#[cfg(test)]
#[test]
fn an_entry_that_nobody_can_read_costs_only_itself() {
    let mut rows = recorded_on_mysql_8_4();
    rows[3] = rows[3].with_fields(&[("lock_type", "".into())]);
    let read = decode_tickets(&rows, 63).unwrap();
    assert_eq!((holders(&read), read.tickets.len(), read.rows, read.unread), (vec!["1452"], 4, 5, 1));
    let unreadable: Vec<_> = rows.iter().map(|row| row.with_fields(&[("lock_type", "".into())])).collect();
    assert!(decode_tickets(&unreadable, 63).is_err(), "then nobody knows anything about the table");
}
