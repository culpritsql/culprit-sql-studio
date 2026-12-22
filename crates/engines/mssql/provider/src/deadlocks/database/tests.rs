use super::*;
use crate::{
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};

const FROM: &str = "2020-01-01T06:00:00Z";
const UNTIL: &str = "2020-01-01T07:00:00Z";

pub(crate) fn configuration() -> Rec {
    Rec::of(&[
        ("event_session_id", Val::Int(4)),
        ("event_id", Val::Int(1)),
        ("target_id", Val::Int(3)),
        ("session_key", Val::Text("a".repeat(64))),
        ("created", Val::Text("2020-01-01T05:00:00.1533333".into())),
        ("memory_kib", Val::Int(1024)),
        ("maximum_events", Val::Int(256)),
    ])
}

pub(crate) fn event(sequence: u64) -> String {
    format!(
        r#"<event name="database_xml_deadlock_report" package="sqlserver" timestamp="2020-01-01T06:00:30.1533333Z"><action name="event_sequence" package="package0"><value>{sequence}</value></action><data name="xml_report"><value><deadlock><victim-list><victimProcess id="p1"/></victim-list><process-list><process id="p1" spid="20" loginname="private-user" hostname="private-host"><inputbuf>SELECT N'private-deadlock-canary'</inputbuf></process><process id="p2" spid="21"><inputbuf>SELECT 1</inputbuf></process></process-list><resource-list><keylock id="r1" objectname="dbo.orders"><owner-list><owner id="p2" mode="X"/></owner-list><waiter-list><waiter id="p1" mode="S"/></waiter-list></keylock></resource-list></deadlock></value></data></event>"#
    )
}

pub(crate) fn target(events: &[String]) -> Rec {
    ring(events, events.len() as u64, 0)
}

pub(crate) fn ring(events: &[String], processed: u64, dropped: u64) -> Rec {
    let xml = format!(
        r#"<RingBufferTarget truncated="0" totalEventsProcessed="{processed}" eventCount="{}" droppedCount="{dropped}">{}</RingBufferTarget>"#,
        events.len(),
        events.join("")
    );
    replace(&target_xml(&xml), &[("execution_count", Val::Int(processed as i64))])
}

pub(crate) fn target_xml(xml: &str) -> Rec {
    Rec::of(&[
        ("target_bytes", Val::Int(xml.encode_utf16().count() as i64 * 2)),
        ("target_xml", Val::Text(xml.into())),
        ("execution_count", Val::Int(0)),
        ("dropped_event_count", Val::Int(0)),
        ("dropped_buffer_count", Val::Int(0)),
    ])
}

async fn capture(io: &mut FakeRead) -> Result<Vec<Event>> {
    read(io, "db", FROM, UNTIL, 257, false).await
}

#[tokio::test]
async fn explicit_bounded_session_keeps_fractional_time_and_exact_event_identity() {
    let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![target(&[event(9007199254740993)])])]);
    let events = capture(&mut io).await.unwrap();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.at, "2020-01-01T06:00:30.153333300Z");
    assert_eq!(event.offset, "9007199254740993");
    assert_eq!(event.position.len(), 64);
    assert_eq!(event.graphs.len(), 1);
    assert_eq!(event.graphs[0].at.as_deref(), Some(event.at.as_str()));
    assert_eq!(event.graphs[0].processes[0].session.as_deref(), Some("20"));
    assert_eq!(io.calls.len(), 2);
    assert_eq!(
        io.calls[1].parameters,
        [
            Parameter::Text(SESSION.into()),
            Parameter::Integer(4),
            Parameter::Text("a".repeat(64)),
            Parameter::Integer(MAX_XML_BYTES),
            Parameter::Text("2020-01-01T05:00:00.1533333".into()),
            Parameter::Integer(1),
            Parameter::Integer(3),
        ]
    );
    assert!(io.calls[0].sql.contains("CAST(s.create_time AS datetime2(7))"));
    assert!(io.calls[1].sql.contains(
        "DATEDIFF_BIG(MICROSECOND,CAST(s.create_time AS datetime2(7)),CONVERT(datetime2(7),@P5,126)))<=10000"
    ));
    for witness in ["c.event_session_id=@P2", "HASHBYTES('SHA2_256',s.address)", "e.event_id=@P6", "ct.target_id=@P7"] {
        assert!(io.calls[1].sql.contains(witness), "{witness}");
    }
    for call in &io.calls {
        assert!(!call.sql.contains("fn_xe_telemetry"));
        assert!(!call.sql.contains("fn_xe_file_target_read_file"));
    }
}

#[tokio::test]
async fn missing_or_unbounded_session_never_reads_target_data() {
    let configurations = [
        vec![],
        vec![replace(&configuration(), &[("memory_kib", Val::Int(1025))])],
        vec![replace(&configuration(), &[("memory_kib", Val::Int(0))])],
        vec![replace(&configuration(), &[("maximum_events", Val::Int(257))])],
        vec![replace(&configuration(), &[("maximum_events", Val::Int(0))])],
        vec![configuration(), configuration()],
    ];
    for configuration in configurations {
        let mut io = FakeRead::new(vec![Ok(configuration)]);
        assert_eq!(capture(&mut io).await.err().unwrap().code, ErrorCode::Unsupported);
        assert_eq!(io.calls.len(), 1);
        assert_eq!(io.calls[0].parameters, [Parameter::Text("culprit_deadlocks".into())]);
        assert!(!io.calls[0].sql.contains("target_data"));
    }
}

#[test]
fn live_session_gate_precedes_the_single_pass_over_the_database_definition() {
    let (active, configured) = CONFIGURATION.split_once("RETURN;").unwrap();
    assert!(active.contains("IF NOT EXISTS (SELECT 1 FROM sys.dm_xe_database_sessions WHERE name=@P1)"));
    assert!(!active.contains("sys.database_event_session"));
    for view in ["events", "actions", "targets", "fields"] {
        let view = format!("sys.database_event_session_{view}");
        assert_eq!(configured.matches(&view).count(), 1, "{view}");
    }
    for requirement in [
        "predicate IS NULL",
        "e.event_id=a.event_id",
        "t.target_id=f.target_id",
        "c.startup_state=1",
        "c.max_memory=2048",
        "c.max_dispatch_latency=5000",
        "N'ALLOW_SINGLE_EVENT_LOSS'",
        "c.memory_partition_mode_desc=N'NONE'",
        "c.track_causality=0",
        "c.max_event_size=0",
    ] {
        assert!(configured.contains(requirement), "{requirement}");
    }
}

#[tokio::test]
async fn malformed_session_ownership_never_authorizes_a_target_read() {
    for invalid in [
        ("session_key", Val::Text("not-a-digest".into())),
        ("created", Val::Text("2020-01-01T05:00:00Z".into())),
        ("event_session_id", Val::Int(-1)),
        ("target_id", Val::Null),
        ("event_id", Val::Int(-1)),
    ] {
        let mut io = FakeRead::new(vec![Ok(vec![replace(&configuration(), &[invalid])])]);
        let error = capture(&mut io).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
        assert_eq!(io.calls.len(), 1);
    }
}

#[tokio::test]
async fn empty_confirmed_buffer_is_distinct_from_a_disappearing_session() {
    let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![target(&[])])]);
    assert!(capture(&mut io).await.unwrap().is_empty());
    let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![])]);
    assert_eq!(CollectionStop::from_error(&capture(&mut io).await.err().unwrap()), CollectionStop::SourceChanged);
}

#[tokio::test]
async fn denied_or_failed_metadata_never_falls_back_to_internal_or_instance_readers() {
    for code in [ErrorCode::PermissionDenied, ErrorCode::Timeout, ErrorCode::QueryFailed] {
        let mut io = FakeRead::new(vec![Err(ReadError::Source(Error::new(code, "fixture")))]);
        assert_eq!(capture(&mut io).await.err().unwrap().code, code);
        assert_eq!(io.calls.len(), 1);
    }
}

#[tokio::test]
async fn oversized_or_truncated_buffer_cannot_become_complete_empty_evidence() {
    let oversized = Rec::of(&[("target_bytes", Val::Int(MAX_XML_BYTES + 1)), ("target_xml", Val::Null)]);
    let truncated = target_xml(r#"<RingBufferTarget truncated="1" eventCount="0"/>"#);
    for target in [oversized, truncated] {
        let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![target])]);
        assert_eq!(CollectionStop::from_error(&capture(&mut io).await.err().unwrap()), CollectionStop::ByteLimit);
    }
}

#[tokio::test]
async fn ring_loss_does_not_invent_an_empty_interval_or_hide_observed_graphs() {
    let latest = event(2).replace("06:00:30.1533333Z", "07:00:00Z");
    for row in [
        ring(&[], 0, 1),
        ring(&[latest], 2, 0),
        replace(&target(&[]), &[("dropped_event_count", Val::Int(1))]),
        replace(&target(&[]), &[("dropped_buffer_count", Val::Int(1))]),
    ] {
        let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![row])]);
        assert_eq!(CollectionStop::from_error(&capture(&mut io).await.err().unwrap()), CollectionStop::RetentionGap);
    }
    let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![ring(&[event(2)], 3, 1)])]);
    assert_eq!(capture(&mut io).await.unwrap()[0].offset, "2");
    let older = event(2).replace("06:00:30.1533333Z", "05:59:59Z");
    let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![ring(&[older], 3, 1)])]);
    assert!(capture(&mut io).await.unwrap().is_empty(), "old losses do not invalidate every later window");
}

#[tokio::test]
async fn invalid_ring_accounting_cannot_be_interpreted_as_zero_loss() {
    for row in [
        target_xml(r#"<RingBufferTarget truncated="0" eventCount="0" totalEventsProcessed="0"/>"#),
        target_xml(r#"<RingBufferTarget truncated="0" eventCount="0" totalEventsProcessed="0" droppedCount="-1"/>"#),
        ring(&[event(1)], 0, 0),
        replace(&target(&[]), &[("execution_count", Val::Null)]),
        replace(&target(&[]), &[("dropped_event_count", Val::Int(-1))]),
        replace(&target(&[]), &[("target_bytes", Val::Int(1))]),
    ] {
        let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![row])]);
        let error = capture(&mut io).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    }
}

#[tokio::test]
async fn malformed_missing_or_ambiguous_event_membership_is_rejected() {
    let missing_sequence =
        event(1).replace(r#"<action name="event_sequence" package="package0"><value>1</value></action>"#, "");
    let invalid_graph = event(1).replace("<process-list>", "<unreadable>").replace("</process-list>", "</unreadable>");
    for row in [
        target_xml("not xml"),
        target_xml(
            r#"<!DOCTYPE x [<!ENTITY e SYSTEM "file:///private">]><RingBufferTarget truncated="0" eventCount="0">&e;</RingBufferTarget>"#,
        ),
        target_xml(r#"<RingBufferTarget truncated="0" eventCount="1" totalEventsProcessed="1" droppedCount="0"/>"#),
        target_xml(r#"<RingBufferTarget eventCount="0" totalEventsProcessed="0" droppedCount="0"/>"#),
        target(&[event(1), event(1)]),
        target(&[missing_sequence]),
        target(&[invalid_graph]),
        target(&[event(1).replace("package0", "sqlserver")]),
        target(&[event(1).replace("xml_report", "unrelated")]),
        target(&[event(1).replace("<value>1</value>", "<value>1</value><value>2</value>")]),
    ] {
        let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![row])]);
        assert!(capture(&mut io).await.is_err());
    }
}

#[tokio::test]
async fn stable_native_identity_survives_clock_jitter_and_same_time_sequences_sort_numerically() {
    let events = vec![event(10), event(2)];
    let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![target(&events)])]);
    let original = capture(&mut io).await.unwrap();
    assert_eq!(original.iter().map(|event| event.offset.as_str()).collect::<Vec<_>>(), ["2", "10"]);
    assert_ne!(original[0].graphs[0].id, original[1].graphs[0].id);
    let next_tick = replace(&configuration(), &[("created", Val::Text("2020-01-01T05:00:00.1566667".into()))]);
    let mut io = FakeRead::new(vec![Ok(vec![next_tick]), Ok(vec![target(&events)])]);
    let repeated = capture(&mut io).await.unwrap();
    assert_eq!(original[0].position, repeated[0].position);
    for change in [
        ("session_key", Val::Text("b".repeat(64))),
        ("event_session_id", Val::Int(5)),
        ("event_id", Val::Int(5)),
        ("target_id", Val::Int(6)),
    ] {
        let mut io = FakeRead::new(vec![Ok(vec![replace(&configuration(), &[change])]), Ok(vec![target(&events)])]);
        let restarted = capture(&mut io).await.unwrap();
        assert_ne!(original[0].file_id, restarted[0].file_id);
        assert_ne!(original[0].position, restarted[0].position);
    }
}

#[tokio::test]
async fn selected_window_is_half_open_and_latest_selection_is_explicit() {
    let events = [
        event(1).replace("06:00:30.1533333Z", "06:00:00Z"),
        event(2),
        event(3).replace("06:00:30.1533333Z", "07:00:00Z"),
    ];
    let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![target(&events)])]);
    let retained = capture(&mut io).await.unwrap();
    assert_eq!(retained.iter().map(|event| event.offset.as_str()).collect::<Vec<_>>(), ["1", "2"]);
    let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![target(&events)])]);
    let latest = read(&mut io, "db", FROM, UNTIL, 1, true).await.unwrap();
    assert_eq!(latest[0].offset, "2");
}

#[tokio::test]
async fn ring_buffer_xml_failure_keeps_its_category_and_position() {
    let xml = "<RingBufferTarget>\n<private-event-sample></wrong></RingBufferTarget>";
    let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![target_xml(xml)])]);
    let error = capture(&mut io).await.err().unwrap();
    assert_eq!(error.code, culprit_model::ErrorCode::QueryFailed);
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    let hint = error.hint.as_deref().unwrap();
    assert!(hint.starts_with("mismatched XML tags at line 2, column "), "{hint}");
    assert!(!serde_json::to_string(&error).unwrap().contains("private-event-sample"));
}
