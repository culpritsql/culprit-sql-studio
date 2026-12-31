use crate::deadlock_history::reads::database::read_with_parser;
use crate::deadlock_history::reads::native::{self, Event};
use crate::event_files::played::at;
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::row::{NativeRow, Val, replace};
use culprit_model::Result;

pub async fn read<R: crate::session::SqlServerSession>(
    io: &mut R,
    database: &str,
    from: &str,
    until: &str,
) -> Result<Vec<Event>> {
    let window = (at(from), at(until));
    read_with_parser(io, database, window).await.map(|(newest, _)| newest.events).map_err(|failure| failure.error)
}

pub fn configuration() -> NativeRow {
    NativeRow::of(&[
        ("event_session_id", Val::Int(4)),
        ("event_id", Val::Int(1)),
        ("target_id", Val::Int(3)),
        ("session_key", Val::Text("a".repeat(64))),
        ("created", Val::Text("2020-01-01T05:00:00.1533333".into())),
        ("memory_kib", Val::Int(1024)),
        ("maximum_events", Val::Int(256)),
    ])
}

pub fn event(sequence: u64) -> String {
    format!(
        r#"<event name="database_xml_deadlock_report" package="sqlserver" timestamp="2020-01-01T06:00:30.1533333Z"><action name="event_sequence" package="package0"><value>{sequence}</value></action><data name="xml_report"><value><deadlock><victim-list><victimProcess id="p1"/></victim-list><process-list><process id="p1" spid="20" loginname="private-user" hostname="private-host"><inputbuf>SELECT N'private-deadlock-canary'</inputbuf></process><process id="p2" spid="21"><inputbuf>SELECT 1</inputbuf></process></process-list><resource-list><keylock id="r1" objectname="dbo.orders"><owner-list><owner id="p2" mode="X"/></owner-list><waiter-list><waiter id="p1" mode="S"/></waiter-list></keylock></resource-list></deadlock></value></data></event>"#
    )
}

pub fn target(events: &[String]) -> NativeRow {
    ring(events, events.len() as u64, 0)
}

pub fn ring(events: &[String], processed: u64, dropped: u64) -> NativeRow {
    let xml = format!(
        r#"<RingBufferTarget truncated="0" totalEventsProcessed="{processed}" eventCount="{}" droppedCount="{dropped}">{}</RingBufferTarget>"#,
        events.len(),
        events.join("")
    );
    replace(&target_xml(&xml), &[("execution_count", Val::Int(processed as i64))])
}

pub fn target_xml(xml: &str) -> NativeRow {
    NativeRow::of(&[
        ("target_bytes", Val::Int(xml.encode_utf16().count() as i64 * 2)),
        ("target_xml", Val::Text(xml.into())),
        ("execution_count", Val::Int(0)),
        ("counted_at", Val::Text("2020-01-01T07:00:00Z".into())),
        ("dropped_event_count", Val::Int(0)),
        ("dropped_buffer_count", Val::Int(0)),
    ])
}

/// A deadlock half a minute before the recording's clock.
pub fn recorded_event() -> String {
    event(1)
        .replace("2020-01-01T06:00:30.1533333Z", "2020-01-01T05:59:30.1533333Z")
        .replace("private-deadlock-canary", CUSTOMER_VALUE)
}

/// A ring with one deadlock.
pub fn recorded() -> Answers {
    let server = NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("db", Val::Text("shop".into())),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
    ]);
    vec![
        (&[native::SERVER], vec![server]),
        (&["AS session_key"], vec![configuration()]),
        (
            &["AS target_xml"],
            vec![replace(&target(&[recorded_event()]), &[("counted_at", Val::Text("2020-01-01T06:00:00Z".into()))])],
        ),
    ]
}
