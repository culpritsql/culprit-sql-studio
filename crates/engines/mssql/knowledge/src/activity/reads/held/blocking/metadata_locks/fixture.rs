use crate::activity::locks::{MssqlLockTransaction, MssqlObjectLockResource};
use crate::activity::reads::held::blocking::fixture::{Answers, bound};
use crate::activity::reads::held::blocking::metadata_locks::data::{NativeEntry, NativeLock, NativeTask};
use crate::activity::reads::held::fixture::details;
use crate::activity::reads::held::page_targets::fixture::participant;
use crate::activity::reads::roster::fixture::position;
use crate::resources::reads::history::fixture::instance_pressure_row;
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;

/// What everybody in this chain waits for, as SQL Server names it.
const OBJECT: &str = "OBJECT: 7:245575913:0 ";

pub fn actors() -> Vec<NativeRow> {
    vec![
        replace(
            &crate::activity::reads::held::blocking::fixture::waiter(),
            &[("wait_type", Val::Text("LCK_M_SCH_S".into())), ("wait_resource", Val::Text(OBJECT.into()))],
        ),
        replace(
            &crate::activity::reads::held::blocking::fixture::waiter(),
            &[
                ("session_id", Val::Int(55)),
                ("sql_handle", Val::Text("CD".repeat(64))),
                ("query_hash", Val::Text("FEDCBA9876543210".into())),
                ("wait_type", Val::Text("LCK_M_SCH_M".into())),
                ("wait_resource", Val::Text(OBJECT.into())),
                ("blocking_session_id", Val::Int(66)),
            ],
        ),
        replace(
            &crate::activity::reads::held::blocking::fixture::owner(),
            &[("session_id", Val::Int(66)), ("transaction_id", Val::Int(1066))],
        ),
    ]
}

pub fn native_lock(session: i32, mode: &str, status: &str, address: u64) -> NativeLock {
    NativeLock {
        session_id: session,
        resource: MssqlObjectLockResource {
            resource_type: "OBJECT".into(),
            subtype: Some(String::new()),
            database_id: 7,
            description: Some(String::new()),
            associated_entity_id: "245575913".into(),
            lock_partition: 0,
            created_without_offset: Some("2019-01-01T00:00:00".into()),
        },
        object_label: Some("dbo.orders".into()),
        mode: Some(mode.into()),
        status: Some(status.into()),
        owner_type: Some("TRANSACTION".into()),
        owner_id: Some(format!("10{session}")),
        owner_guid: None,
        owner_address: Some(format!("{address:016X}")),
        request_id: Some(0),
        execution_context_id: Some(0),
        transaction: Some(MssqlLockTransaction {
            id: format!("10{session}"),
            begun_without_offset: "2020-01-01T07:58:30".into(),
            active_local_user_transaction: Some(true),
        }),
    }
}

pub fn entries() -> Vec<NativeEntry> {
    let mut entries = vec![
        NativeEntry::Lock(Box::new(native_lock(42, "Sch-S", "WAIT", 42))),
        NativeEntry::Lock(Box::new(native_lock(55, "IX", "GRANT", 155))),
        NativeEntry::Lock(Box::new(native_lock(55, "Sch-M", "WAIT", 55))),
        NativeEntry::Lock(Box::new(native_lock(66, "IX", "GRANT", 66))),
    ];
    entries.extend([waits_for(42, 55), waits_for(55, 66)]);
    entries
}

pub fn waits_for(waiter: i32, blocker: i32) -> NativeEntry {
    NativeEntry::Task(NativeTask {
        task_address: format!("000000000000FF{waiter}"),
        session_id: waiter,
        execution_context_id: 0,
        owner_address: Some(format!("{:016X}", waiter as u64)),
        blocking_session_id: Some(blocker),
        blocker_execution_context_id: Some(0),
    })
}

pub fn fields(row: &NativeRow, changes: &[(&str, Val)]) -> NativeRow {
    let mut columns = row
        .columns()
        .filter(|(name, _)| !changes.iter().any(|(changed, _)| name == changed))
        .map(|(name, value)| (name, value.clone()))
        .collect::<Vec<_>>();
    columns.extend_from_slice(changes);
    NativeRow::of(&columns)
}

pub fn endpoint(entries: Vec<NativeEntry>) -> Vec<NativeRow> {
    endpoint_of(&actors(), entries)
}

/// The locks of these sessions, and what each of them does at that moment. SQL Server makes NULL of a list without a row.
pub fn endpoint_of(actors: &[NativeRow], entries: Vec<NativeEntry>) -> Vec<NativeRow> {
    let payload = if entries.is_empty() { Val::Null } else { Val::Text(serde_json::to_string(&entries).unwrap()) };
    let mut rows = vec![NativeRow::of(&[
        ("ordinal", Val::Int(-1)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("population_visible", Val::Bool(true)),
        ("list", Val::Text("read".into())),
        ("lock_payload", payload),
    ])];
    for row in actors {
        let Some(Val::Int(session)) = row.get("session_id") else { panic!("{row:?} is no session") };
        let checked = participant(position(actors, &session.to_string()), row);
        let is_idle = row.get("request_id") == Some(&Val::Null);
        let checked = if is_idle {
            fields(
                &checked,
                &[
                    ("checked_session_id", Val::Null),
                    ("checked_request_id", Val::Null),
                    ("checked_request_generation", Val::Null),
                    ("checked_sql_handle", Val::Null),
                    ("checked_begin", Val::Null),
                    ("checked_end", Val::Null),
                    ("checked_database_id", Val::Null),
                    ("checked_wait_type", Val::Null),
                    ("checked_wait_resource", Val::Null),
                    ("checked_plan_handle", Val::Null),
                    ("checked_query_hash", Val::Null),
                    ("checked_plan_hash", Val::Null),
                ],
            )
        } else {
            checked
        };
        rows.push(fields(
            &checked,
            &[
                ("native_session_id", Val::Int(*session)),
                ("native_login", Val::Text("2020-01-01T07:00:00.1533333".into())),
                ("current_requests", Val::Int(if is_idle { 0 } else { 1 })),
                ("request_transaction_id", if is_idle { Val::Null } else { Val::Int(1000 + session) }),
                ("population_visible", Val::Bool(true)),
                ("lock_payload", Val::Null),
            ],
        ));
    }
    rows
}

/// The reader proves the request and its server, obtains SQL, then asks about locks.
/// The last lock list shares its statement with the three source results.
pub const CHECK: usize = super::super::fixture::SESSIONS + 1;
pub const TEXTS: usize = CHECK + 4;
pub const FIRST_LOCKS: usize = TEXTS + 1;
pub const LAST_LOCKS: usize = FIRST_LOCKS + 1;

pub fn replies(first: Vec<NativeRow>, last: Vec<NativeRow>) -> Vec<ReadResult<Vec<NativeRow>>> {
    Answers {
        server: bound,
        load: Ok(vec![instance_pressure_row()]),
        sessions: Ok(actors()),
        locks: vec![Ok(first), Ok(last)],
        check: Some(Ok(vec![participant(position(&actors(), "42"), &actors()[0])])),
        parts: vec![Ok(vec![details(1, "SELECT id FROM dbo.orders")])],
    }
    .in_order()
}
