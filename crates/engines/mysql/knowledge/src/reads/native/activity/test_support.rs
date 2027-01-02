use super::*;
#[cfg(test)]
use crate::{
    reads::Flavor,
    reads::native::metadata::{ConnectionContext, Metadata},
};
#[cfg(test)]
use culprit_model::DatabaseIdentity;

#[cfg(test)]
pub fn metadata() -> Metadata {
    Metadata {
        connection: ConnectionContext {
            database: DatabaseIdentity::server(crate::ID, "shop", "fixture.invalid", 3306, None),
            database_name: "shop".into(),
            spelling: crate::names::Spelling::Stored,
            server_id: 1,
            server_name: "fixture".into(),
            connection_id: 90,
            version: "8.4.0".into(),
            flavor: Flavor::Mysql,
            login: "monitor@localhost".into(),
            at: "2020-01-01T06:00:00Z".into(),
            performance_schema: true,
            read_only: false,
        },
        grants: crate::grants::test_support::login("SELECT, PROCESS"),
        started_second: Some(1),
        member: None,
    }
}
pub fn consumers(enabled: bool) -> Vec<Rec> {
    ["global_instrumentation", "thread_instrumentation", "events_statements_current"]
        .map(|name| {
            Rec::from_values(vec![
                ("name", Value::from(name)),
                ("enabled", Value::from(if enabled { "YES" } else { "NO" })),
            ])
        })
        .into()
}
/// The answer about the text of one session. `event` counts the statements of its thread.
pub fn text(id: u64, event: u64, sql: &str) -> Rec {
    Rec::from_values(vec![
        ("thread_id", Value::from(id + 100)),
        ("event_id", Value::from(event)),
        ("timer_start", Value::from(4u64)),
        ("error", Value::from(0u64)),
        ("lock_time", Value::from(0u64)),
        ("info", Value::Null),
        ("sql_text", Value::from(sql)),
        ("sql_text_bytes", Value::from(sql.len() as u64)),
        ("is_listed", Value::from(0u64)),
        ("is_cut", Value::from(0u64)),
    ])
}
pub fn row(id: u64, command: &str, current: bool) -> Rec {
    row_with(id, command, current, &[])
}
/// The question about some sessions of a chain, as this server gets it.
pub fn participants_query(sessions: usize, flavor: crate::reads::Flavor, version: &str) -> String {
    let lists = crate::innodb_transactions::lists::InnodbLists::of(flavor, version);
    selected_participants_query(sessions, sessions + 1, lists).unwrap()
}
/// InnoDB lists an open transaction of the session, which waits for a row if `row_wait_ms` is there.
pub fn in_transaction(row: Rec, transaction: u64, age_ms: u64, row_wait_ms: Option<u64>) -> Rec {
    row.with_fields(&[
        ("transaction_id", Value::from(transaction)),
        ("transaction_state", Value::from(if row_wait_ms.is_some() { "LOCK WAIT" } else { "RUNNING" })),
        ("transaction_ms", Value::from(age_ms)),
        ("row_wait_ms", row_wait_ms.map_or(Value::Null, Value::from)),
    ])
}
/// The rows of a poll that lists these sessions. Each row also has the numbers of the whole list.
pub fn polled(sessions: Vec<Rec>) -> Vec<Rec> {
    let sleeps = |row: &Rec| row.text("command").as_deref() == Some("Sleep");
    let kind = |row: &Rec| match row.text("state") {
        Some(state) if crate::activity::waits_for_metadata(&state) => 0,
        _ if row.unsigned("transaction_id").unwrap().is_some() => 1 + u64::from(sleeps(row)),
        _ => 3 + u64::from(sleeps(row)),
    };
    let kinds: Vec<_> = sessions.iter().map(kind).collect();
    let of_kind = |kind: u64| kinds.iter().filter(|one| **one == kind).count() as u64;
    let running = sessions.iter().filter(|row| !sleeps(row)).count() as u64;
    let numbers = [
        ("sessions", sessions.len() as u64),
        ("lock_waiting_sessions", of_kind(0)),
        ("waiting_sessions", of_kind(0)),
        ("running_sessions", running),
        ("left_open_sessions", of_kind(2)),
        ("row_waits_now", 0),
        ("row_waits_listed", 0),
    ];
    let listed = |(number, row): (usize, &Rec)| {
        let before = kinds[..number].iter().filter(|one| **one == kinds[number]).count() as u64;
        let own = [("kind", kinds[number]), ("place", before + 1)];
        let numbers: Vec<_> =
            numbers.into_iter().chain(own).map(|(name, number)| (name, Value::UInt(number))).collect();
        row.with_fields(&numbers)
    };
    sessions.iter().enumerate().map(listed).collect()
}
pub fn row_with(id: u64, command: &str, current: bool, changes: &[(&str, Value)]) -> Rec {
    let mut values = vec![
        ("id", Value::from(id)),
        ("thread_id", Value::from(id + 100)),
        ("thread_type", Value::from("FOREGROUND")),
        ("thread_name", Value::from("thread/sql/one_connection")),
        ("db", Value::from("shop")),
        ("user_name", Value::from("app")),
        ("host", Value::from("client")),
        ("command", Value::from(command)),
        ("state", Value::from("executing")),
        ("seconds", Value::from(0u64)),
        ("instrumented", Value::from("YES")),
        ("statement_thread_id", Value::from(id + 100)),
        ("event_id", Value::from(3u64)),
        ("timer_start", Value::from(4u64)),
        ("elapsed_ps", Value::from(10_000_000_000u64)),
        ("end_event_id", if current { Value::Null } else { Value::from(3u64) }),
        ("request_db", Value::from("shop")),
        ("query_hash", Value::from("native-digest")),
        ("statement_event", if current { Value::from("statement/sql/select") } else { Value::Null }),
        ("observed_at", Value::from("2020-01-01T06:00:00.100000Z")),
        ("transaction_id", Value::Null),
        ("transaction_state", Value::Null),
        ("transaction_ms", Value::Null),
        ("row_wait_ms", Value::Null),
        ("info", Value::Null),
        ("sql_text", Value::Null),
        ("sql_text_bytes", Value::Null),
        ("is_listed", Value::from(0u64)),
        ("is_cut", Value::from(0u64)),
    ];
    for (name, value) in changes {
        values.iter_mut().find(|(column, _)| column == name).expect("known native activity field").1 = value.clone();
    }
    Rec::from_values(values)
}

/// A value of the application that only the server's status text has.
#[cfg(test)]
pub const MARKED: &str = "MARKED VALUE";

/// The text around these transactions, as MariaDB prints it, or MySQL.
#[cfg(test)]
pub fn status(product: &str, transactions: &[String]) -> Vec<Rec> {
    let list = transactions.concat().replace("MariaDB thread", &format!("{product} thread"));
    let text = format!("LIST OF TRANSACTIONS FOR EACH SESSION:\n{list}--------\nEND OF INNODB MONITOR OUTPUT\n");
    vec![Rec::from_values(vec![("status", text.as_str().into())])]
}

#[cfg(test)]
pub fn waits_in_the_text(session: u64, row: u64) -> String {
    let id = 400 + session;
    format!(
        "---TRANSACTION {id}, ACTIVE 7 sec starting index read\nLOCK WAIT 2 lock struct(s), heap size 1128, 1 row lock(s)\n\
         MariaDB thread id {session}, OS thread handle 1, query id 28 client app Updating\nUPDATE items SET n='{MARKED}'\n\
         ------- TRX HAS BEEN WAITING 7000000 us FOR THIS LOCK TO BE GRANTED:\n\
         RECORD LOCKS space id 5 page no 3 n bits 72 index PRIMARY of table `shop`.`items` trx id {id} lock_mode X waiting\n\
         Record lock, heap no {row} PHYSICAL RECORD: n_fields 5; compact format; info bits 0\n 1: len 5; hex 00; asc {MARKED};;\n\
         ------------------\n"
    )
}

#[cfg(test)]
pub fn has_rows_in_the_text(session: u64) -> String {
    format!(
        "---TRANSACTION {}, ACTIVE 90 sec\n2 lock struct(s), heap size 1128, 1 row lock(s), undo log entries 3\n\
         MariaDB thread id {session}, OS thread handle 1, query id 26 client app\n",
        400 + session
    )
}
