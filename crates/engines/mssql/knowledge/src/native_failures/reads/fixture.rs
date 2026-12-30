use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::row::{NativeRow, Val, replace};

pub fn sys_health_config() -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text("2026-10-11T12:00:01Z".into())),
        ("event_session_id", Val::Int(65536)),
        ("target_id", Val::Int(1)),
        ("target_package", Val::Text("package0".into())),
        ("file_path_type", Val::Text("nvarchar".into())),
        ("file_path_bytes", Val::Int(72)),
        ("file_path", Val::Text("/var/opt/mssql/log/system_health.xel".into())),
        ("max_file_size_mb", Val::Int(5)),
        ("max_rollover_files", Val::Int(4)),
        ("has_error_reported", Val::Int(1)),
        ("has_attention", Val::Int(1)),
        ("has_deadlock_report", Val::Int(1)),
        ("has_event_predicate", Val::Int(0)),
    ])
}

pub fn xel_row(file_name: &str, file_offset: i64, timestamp_utc: &str, xml: &str) -> NativeRow {
    NativeRow::of(&[
        ("file_name", Val::Text(file_name.into())),
        ("file_offset", Val::Int(file_offset)),
        ("timestamp_utc", Val::Text(timestamp_utc.into())),
        ("event_xml", Val::Text(xml.into())),
    ])
}

/// Where the newest events of a server begin: all of them fit, and there is no older file.
pub fn newest_events(found: i64) -> NativeRow {
    NativeRow::of(&[
        ("found", Val::Int(found)),
        ("path", if found == 0 { Val::Null } else { Val::Text("/var/opt/mssql/log/system_health_0_100.xel".into()) }),
        ("oldest", Val::Null),
        ("buffer_before", Val::Null),
        ("read_since", Val::Null),
        ("unread_file", Val::Null),
        ("unread_bytes", Val::Null),
        ("next_file", Val::Null),
        ("next_after", Val::Null),
    ])
}

pub fn error_xml(at: &str, number: u32, severity: u8, intercepted: bool) -> String {
    format!(
        "<event name=\"error_reported\" package=\"sqlserver\" timestamp=\"{at}\"><data name=\"error_number\"><value>{number}</value></data><data name=\"severity\"><value>{severity}</value></data><data name=\"state\"><value>1</value></data><data name=\"is_intercepted\"><value>{intercepted}</value></data><data name=\"message\"><value>private error text</value></data></event>"
    )
}

pub fn database_session() -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text("2026-10-11T12:00:01Z".into())),
        ("event_session_id", Val::Int(65537)),
        ("generation", Val::Text("2026-10-11T11:55:00.0000000".into())),
        ("memory_kib", Val::Int(1024)),
        ("maximum_events", Val::Int(256)),
        ("has_error_reported", Val::Int(1)),
        ("has_attention", Val::Int(1)),
        ("has_deadlock_report", Val::Int(1)),
        ("has_event_predicate", Val::Int(0)),
    ])
}

pub fn database_ring() -> NativeRow {
    ring_of(&error_xml("2026-10-11T12:00:01.1000000Z", 1222, 16, false))
}

fn ring_of(event: &str) -> NativeRow {
    let ring_xml =
        format!("<RingBufferTarget truncated=\"0\" eventCount=\"1\" droppedCount=\"0\">{event}</RingBufferTarget>");
    NativeRow::of(&[
        ("observed_until", Val::Text("2026-10-11T12:00:02Z".into())),
        ("target_bytes", Val::Int((ring_xml.len() * 2) as i64)),
        ("target_xml", Val::Text(ring_xml)),
    ])
}

pub fn azure_database() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("azure-db".into())),
        ("incarnation", Val::Text("00000000-0000-0000-0000-000000000001".into())),
        ("physical_incarnation", Val::Text("00000000-0000-0000-0000-000000000002".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}

/// Half a minute before the recording's clock.
const RECORDED_AT: &str = "2020-01-01T05:59:30.2234567Z";

/// A query that waited too long for a lock.
fn recorded_error() -> String {
    let sql = format!(
        "<action name=\"sql_text\" package=\"sqlserver\"><value>SELECT '{CUSTOMER_VALUE}'</value></action></event>"
    );
    error_xml(RECORDED_AT, 1222, 16, false).replace("</event>", &sql)
}

/// A server whose own files kept one failure.
pub fn recorded_files() -> Answers {
    let event = xel_row("/var/opt/mssql/log/system_health_0_100.xel", 512, RECORDED_AT, &recorded_error());
    vec![
        (&["AS file_path_type"], vec![sys_health_config()]),
        (&["AS unread_file"], vec![newest_events(1)]),
        (&["f.event_xml"], vec![event]),
    ]
}

/// A database whose own event session kept one failure in its memory.
pub fn recorded_ring() -> Answers {
    ring_with(&recorded_error())
}

/// A database that also has the session for the history of its deadlocks.
pub fn recorded_ring_with_a_deadlock() -> Answers {
    use crate::deadlock_history::reads::database::fixture::{configuration, recorded_event};
    let mut answers = ring_with(&recorded_event());
    answers.push((&["AS session_key"], vec![configuration()]));
    answers
}

fn ring_with(event: &str) -> Answers {
    let session = [("generation", Val::Text("2020-01-01T05:55:00.0000000".into()))];
    let ring = [("observed_until", Val::Text("2020-01-01T06:00:00Z".into()))];
    vec![
        (&["AS generation"], vec![replace(&database_session(), &session)]),
        (&["AS target_xml"], vec![replace(&ring_of(event), &ring)]),
    ]
}
