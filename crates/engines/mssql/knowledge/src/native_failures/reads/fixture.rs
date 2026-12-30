use super::{List, MAX_EVENT_ROWS, Room, bounded_budget};
use crate::event_files::{
    Log,
    fixture::{FILE, event_row, file_row, flood, unlisted_files},
    walk::FIRST_STEP,
};
use crate::plan_capture::fixture::{event_of, whole_graph};
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::row::{NativeRow, Val, replace};
use crate::session::SqlServerSession;
use chrono::{DateTime, Utc};
use culprit_model::{Result, coverage::UnreadLog, parse_utc_instant};
use culprit_protocol::CollectionBudget;

/// The reads of one list of failures, from the event files of a real server.
pub struct Reads {
    list: List,
    pub budget: CollectionBudget,
}

impl Reads {
    /// `by_time` is false for a server that compares times in no known way.
    pub fn new(by_time: bool) -> Self {
        let list = if by_time { List::default() } else { List::without_times() };
        Self { list, budget: bounded_budget(&CollectionBudget::default()) }
    }

    /// Whether the last read could ask for the failures of a shorter time. In some hours nobody can.
    pub fn found_by_time(&self, now: DateTime<Utc>) -> bool {
        self.list.can_ask_for(now)
    }

    /// When the listed failures happened, the oldest first, and what is still unread.
    pub async fn next<R: SqlServerSession>(
        &mut self,
        io: &mut R,
        pattern: &str,
        now: DateTime<Utc>,
    ) -> Result<(Vec<DateTime<Utc>>, Option<UnreadLog>)> {
        let unread = self.list.read_on(io, &Log::usual(pattern), now, Room::of(&self.budget)).await?;
        let failures = self.list.failures()?;
        let times = failures.iter().filter_map(|failure| parse_utc_instant(failure.timestamp_utc.as_deref()?).ok());
        Ok((times.collect(), unread))
    }
}

pub fn sys_health_config() -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text("2026-10-11T12:00:01Z".into())),
        ("event_session_id", Val::Int(65536)),
        ("max_dispatch_latency", Val::Int(120_000)),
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

pub fn error_xml(at: &str, number: u32, severity: u8, intercepted: bool) -> String {
    format!(
        "<event name=\"error_reported\" package=\"sqlserver\" timestamp=\"{at}\"><data name=\"error_number\"><value>{number}</value></data><data name=\"severity\"><value>{severity}</value></data><data name=\"state\"><value>1</value></data><data name=\"is_intercepted\"><value>{intercepted}</value></data><data name=\"message\"><value>private error text</value></data></event>"
    )
}

/// A client gave up after two and a half seconds.
pub fn attention_xml(at: &str, statement: &str) -> String {
    format!(
        "<event name=\"attention\" package=\"sqlserver\" timestamp=\"{at}\"><data name=\"duration\"><value>2500000</value></data><action name=\"session_id\" package=\"sqlserver\"><value>59</value></action><action name=\"client_app_name\" package=\"sqlserver\"><value>checkout-api</value></action><action name=\"sql_text\" package=\"sqlserver\"><value>{statement}</value></action></event>"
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
    vec![
        (&["AS file_path_type"], vec![sys_health_config()]),
        (&["AS written_later"], vec![file_row(FILE)]),
        (&["object_name=N'error_reported'"], vec![event_row(1, 4_096, RECORDED_AT, &recorded_error())]),
        (&["object_name=N'attention'"], vec![]),
        (&["object_name=N'xml_deadlock_report'"], vec![]),
    ]
}

/// A server that doesn't list its files, with a flood of each kind of failure at once. The first answer says how fast the
/// server is, so the steps for the other kinds ask for all that a list has room for, and for one more.
pub fn recorded_flood() -> Answers {
    let errors = flood(FIRST_STEP, |at| error_xml(at, 1222, 16, false));
    let known = vec![errors[0].clone()];
    let all_and_one = MAX_EVENT_ROWS + 1;
    let statement = format!("SELECT '{CUSTOMER_VALUE}'");
    let first = NativeRow::of(&[("first_at", Val::Text("2020-01-01T05:00:00Z".into()))]);
    vec![
        (&["AS file_path_type"], vec![sys_health_config()]),
        (&["AS written_later"], vec![unlisted_files()]),
        (&["AS first_at"], vec![first]),
        (&["object_name=N'error_reported') named"], errors),
        // The server finds an event by its time, and only that one.
        (&["object_name=N'error_reported' AND"], known),
        (&["object_name=N'error_reported' AND"], vec![]),
        (&["object_name=N'attention') named"], flood(all_and_one, |at| attention_xml(at, &statement))),
        (&["object_name=N'attention' AND"], vec![]),
        (&["object_name=N'xml_deadlock_report') named"], flood(all_and_one, |at| event_of(at, &whole_graph("A7")))),
        (&["object_name=N'xml_deadlock_report' AND"], vec![]),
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
