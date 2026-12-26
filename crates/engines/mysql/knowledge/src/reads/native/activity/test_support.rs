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
        database_wide: true,
        process_wide: true,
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
        ("info", Value::Null),
        ("sql_text", Value::from(sql)),
        ("sql_text_bytes", Value::from(sql.len() as u64)),
    ])
}
pub fn row(id: u64, command: &str, current: bool) -> Rec {
    row_with(id, command, current, &[])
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
    ];
    for (name, value) in changes {
        values.iter_mut().find(|(column, _)| column == name).expect("known native activity field").1 = value.clone();
    }
    Rec::from_values(values)
}
