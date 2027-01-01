use super::fixture::{configuration, event, read, ring, target, target_xml};
use super::*;
use crate::event_files::{histories::none_goes_wrong, played::at};
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use chrono::TimeDelta;

const FROM: &str = "2020-01-01T06:00:00Z";
const UNTIL: &str = "2020-01-01T07:00:00Z";

async fn capture(io: &mut FakeRead) -> Result<Vec<Event>> {
    let mut events = read(io, "db", FROM, UNTIL).await?;
    events.reverse();
    Ok(events)
}

#[tokio::test]
async fn explicit_bounded_session_keeps_fractional_time_and_exact_event_identity() {
    let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![target(&[event(9007199254740993)])])]);
    let events = capture(&mut io).await.unwrap();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.at, "2020-01-01T06:00:30.153333300Z");
    assert_eq!(event.offset, "9007199254740993");
    assert!(event.proof.is_valid());
    assert_eq!(event.graphs.len(), 1);
    assert_eq!(event.graphs[0].at.as_deref(), Some(event.at.as_str()));
    assert_eq!(event.graphs[0].processes[0].session.as_deref(), Some("20"));
    assert_eq!(io.calls.len(), 2);
    assert_eq!(
        io.calls[1].parameters,
        [
            SqlParameter::Text(SESSION.into()),
            SqlParameter::Integer(4),
            SqlParameter::Text("a".repeat(64)),
            SqlParameter::Integer(MAX_XML_BYTES),
            SqlParameter::Text("2020-01-01T05:00:00.1533333".into()),
            SqlParameter::Integer(1),
            SqlParameter::Integer(3),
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
        assert_eq!(io.calls[0].parameters, [SqlParameter::Text("culprit_deadlocks".into())]);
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
    let oversized = NativeRow::of(&[("target_bytes", Val::Int(MAX_XML_BYTES + 1)), ("target_xml", Val::Null)]);
    let truncated = target_xml(r#"<RingBufferTarget truncated="1" eventCount="0"/>"#);
    for target in [oversized, truncated] {
        let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![target])]);
        assert_eq!(CollectionStop::from_error(&capture(&mut io).await.err().unwrap()), CollectionStop::ByteLimit);
    }
}

/// What one read of this ring says: how many deadlocks it has, before which time some can be missing, how far it got, and
/// what the next one has to know.
async fn covered(row: NativeRow, after: Option<&str>, room: usize) -> Covered {
    let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![row])]);
    let mut session = ConfiguredSession::probe(&mut io).await.unwrap().unwrap();
    session.events(&mut io, "db", (at(FROM), at(UNTIL)), after, room).await.unwrap()
}

fn event_at(sequence: u64, time: &str) -> String {
    event(sequence).replace("2020-01-01T06:00:30.1533333Z", time)
}

fn dropped(row: &NativeRow, counter: &str) -> NativeRow {
    replace(row, &[(counter, Val::Int(1))])
}

/// Nobody knows when the session dropped something. So the answer can't say that any part of its time is whole.
#[tokio::test]
async fn a_session_that_dropped_events_never_has_everything() {
    let until = Some(at(UNTIL).to_rfc3339());
    let nothing = target(&[]);
    for row in [
        ring(&[], 0, 1),
        ring(&[event_at(2, UNTIL)], 2, 0),
        dropped(&nothing, "dropped_event_count"),
        dropped(&nothing, "dropped_buffer_count"),
    ] {
        let covered = covered(row, None, 50).await;
        assert_eq!((covered.events.len(), covered.retained_from), (0, until.clone()));
    }
    // One from before the window is still there. The answer once took that for a sign that nothing newer was lost.
    let older = event_at(1, "2020-01-01T05:59:59Z");
    let both = target(&[older.clone(), event(2)]);
    for row in
        [dropped(&both, "dropped_event_count"), dropped(&both, "dropped_buffer_count"), ring(&[older, event(2)], 2, 1)]
    {
        let covered = covered(row, None, 50).await;
        assert_eq!((covered.events.len(), covered.retained_from), (1, until.clone()));
    }
}

/// The ring keeps the newest events, so what it lost from this window is older than all that is left.
#[tokio::test]
async fn a_partly_overwritten_ring_names_the_lost_time_and_still_gives_the_events_that_are_left() {
    // It can also have lost one of the very same time.
    let left = Some(at("2020-01-01T06:00:30.1533334Z").to_rfc3339());
    let overwritten = covered(ring(&[event(2)], 3, 0), None, 50).await;
    assert_eq!((overwritten.events.len(), overwritten.retained_from), (1, left));
    // Without a sign of loss, there may simply have been nothing before it.
    let whole = covered(target(&[event(2)]), None, 50).await;
    assert_eq!((whole.events.len(), whole.retained_from), (1, None));
    // An event from before the window is left, so what was lost is older still.
    let older = event_at(1, "2020-01-01T05:59:59Z");
    let whole = covered(ring(&[older, event(2)], 4, 0), None, 50).await;
    assert_eq!((whole.events.len(), whole.retained_from), (1, None));
}

/// More than there was room for once made every read fail as long as the ring had them.
#[tokio::test]
async fn deadlocks_without_room_wait_for_the_next_read() {
    let events: Vec<_> = (1..=7).map(|nth| event_at(nth, &format!("2020-01-01T06:00:0{nth}Z"))).collect();
    let first = covered(target(&events), None, 3).await;
    let offsets = |covered: &Covered| covered.events.iter().map(|event| event.offset.clone()).collect::<Vec<_>>();
    assert_eq!(offsets(&first), ["1", "2", "3"]);
    assert_eq!(first.read_until, Some(at("2020-01-01T06:00:04Z").to_rfc3339()));
    assert_eq!(first.retained_from, None);
    // If one moment has too many, the others would never come.
    let events: Vec<_> = (1..=5).map(event).collect();
    let crowded = covered(target(&events), None, 3).await;
    let next = Some(at("2020-01-01T06:00:30.1533334Z").to_rfc3339());
    assert_eq!((crowded.events.len(), crowded.read_until, crowded.retained_from), (3, next.clone(), next));
}

/// A session of a database, and a collector that reads it every minute.
struct Session {
    now: DateTime<Utc>,
    started: DateTime<Utc>,
    starts: u64,
    kept: Vec<(u64, DateTime<Utc>)>,
    came: u64,
    dropped: u64,
    /// Everything that happened, also what the session lost.
    happened: Vec<DateTime<Utc>>,
    told: Vec<DateTime<Utc>>,
    gaps: Vec<(DateTime<Utc>, DateTime<Utc>)>,
    last_until: DateTime<Utc>,
    position: Option<String>,
}

impl Session {
    const MOST_KEPT: usize = 6;

    fn new() -> Self {
        let now = at(FROM);
        Self {
            now,
            started: now,
            starts: 1,
            kept: vec![],
            came: 0,
            dropped: 0,
            happened: vec![],
            told: vec![],
            gaps: vec![],
            last_until: now,
            position: None,
        }
    }

    fn deadlock(&mut self, is_lost: bool) {
        self.now += TimeDelta::milliseconds(7);
        self.happened.push(self.now);
        if is_lost {
            self.dropped += 1;
            return;
        }
        self.came += 1;
        self.kept.push((self.came, self.now));
        if self.kept.len() > Self::MOST_KEPT {
            self.kept.remove(0);
        }
    }

    fn restart(&mut self) {
        self.now += TimeDelta::seconds(1);
        (self.started, self.came, self.dropped) = (self.now, 0, 0);
        self.starts += 1;
        self.kept.clear();
    }

    /// `meanwhile` happens between the question for the time and the one for the ring.
    async fn poll(&mut self, room: usize, meanwhile: impl FnOnce(&mut Self)) {
        let (from, until) = (self.last_until, self.now);
        meanwhile(self);
        let events: Vec<_> = self.kept.iter().map(|(nth, at)| event_at(*nth, &utc(*at))).collect();
        let row = replace(
            &ring(&events, self.came, 0),
            &[("dropped_event_count", Val::Int(self.dropped as i64)), ("counted_at", Val::Text(utc(self.now)))],
        );
        let started = utc(self.started).trim_end_matches("00Z").to_owned();
        let configuration = replace(
            &configuration(),
            &[
                ("created", Val::Text(started)),
                ("session_key", Val::Text(format!("{:064x}", u128::from(self.starts) << 100))),
            ],
        );
        let mut io = FakeRead::new(vec![Ok(vec![configuration]), Ok(vec![row])]);
        let mut session = ConfiguredSession::probe(&mut io).await.unwrap().unwrap();
        let after = self.position.take();
        let covered = session.events(&mut io, "db", (from, until), after.as_deref(), room).await.unwrap();
        self.told.extend(covered.events.iter().map(|event| at(&event.at)));
        self.gaps.extend(covered.retained_from.as_deref().map(|end| (from, at(end))));
        self.last_until = covered.read_until.as_deref().map_or(until, at);
        self.position = covered.next;
        self.check();
    }

    fn check(&self) {
        for time in self.happened.iter().filter(|time| **time < self.last_until) {
            let told = self.told.iter().filter(|told| *told == time).count();
            let is_in_a_gap = self.gaps.iter().any(|(from, until)| from <= time && time < until);
            assert!(told == 1 || told == 0 && is_in_a_gap, "{time} came {told} times, the gaps are {:?}", self.gaps);
        }
    }
}

#[test]
fn whatever_the_session_loses_is_told_or_named() {
    none_goes_wrong(300, 0, &[], async |history, _| {
        let mut chance = history.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = |limit: u64| {
            chance = chance.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (chance >> 33) % limit
        };
        let mut session = Session::new();
        for _ in 0..12 {
            session.now += TimeDelta::seconds(60);
            for _ in 0..below(4) {
                (0..below(5)).for_each(|_| session.deadlock(false));
                match below(6) {
                    0 => session.deadlock(true),
                    1 => session.restart(),
                    _ => {}
                }
            }
            session.now += TimeDelta::milliseconds(1);
            let (room, meanwhile) = ([50, 3][below(2) as usize], below(6));
            let change = |session: &mut Session| match meanwhile {
                0 => session.deadlock(false),
                1 => session.deadlock(true),
                2 => (0..7).for_each(|_| session.deadlock(false)),
                _ => {}
            };
            session.poll(room, change).await;
        }
    });
}

/// A counter that stands still says that nothing was lost since the last read.
#[tokio::test]
async fn an_old_loss_is_only_told_once() {
    let mut session = Session::new();
    let minute = async |session: &mut Session, lose: bool| {
        session.now += TimeDelta::seconds(60);
        session.deadlock(lose);
        session.now += TimeDelta::seconds(1);
        let known = session.gaps.len();
        session.poll(50, |session| session.now += TimeDelta::milliseconds(300)).await;
        session.gaps[known..].iter().map(|(from, until)| (*until - *from).num_milliseconds()).collect::<Vec<_>>()
    };
    assert!(minute(&mut session, false).await.is_empty());
    assert_eq!(
        minute(&mut session, true).await,
        [61_307],
        "the session can have dropped it at any time since the last read"
    );
    assert_eq!(minute(&mut session, false).await, [300], "or while the last read asked for the ring");
    for _ in 0..10 {
        assert!(minute(&mut session, false).await.is_empty());
    }
    session.restart();
    let after_the_start = minute(&mut session, false).await;
    assert_eq!(after_the_start, [1_300], "the ring was empty when the session started again");
    assert!(minute(&mut session, false).await.is_empty(), "a smaller counter isn't a loss");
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
    assert_eq!(original[0].graphs, original[1].graphs, "the place in the buffer isn't part of a deadlock's ID");
    assert_ne!(original[0].proof, original[1].proof);
    let next_tick = replace(&configuration(), &[("created", Val::Text("2020-01-01T05:00:00.1566667".into()))]);
    let mut io = FakeRead::new(vec![Ok(vec![next_tick]), Ok(vec![target(&events)])]);
    let repeated = capture(&mut io).await.unwrap();
    assert_eq!(original[0].proof, repeated[0].proof);
    for change in [
        ("session_key", Val::Text("b".repeat(64))),
        ("event_session_id", Val::Int(5)),
        ("event_id", Val::Int(5)),
        ("target_id", Val::Int(6)),
    ] {
        let mut io = FakeRead::new(vec![Ok(vec![replace(&configuration(), &[change])]), Ok(vec![target(&events)])]);
        let restarted = capture(&mut io).await.unwrap();
        assert_ne!(original[0].file_id, restarted[0].file_id);
        assert_ne!(original[0].proof, restarted[0].proof);
        assert_eq!(original[0].graphs, restarted[0].graphs);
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
    let latest = read(&mut io, "db", FROM, UNTIL).await.unwrap();
    assert_eq!(latest.iter().map(|event| event.offset.as_str()).collect::<Vec<_>>(), ["2", "1"]);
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

/// A read looks at the ring twice. In between, the session can have begun again or dropped a deadlock, and then the second
/// look doesn't have what the first one had.
#[tokio::test]
async fn a_ring_that_counts_less_or_dropped_something_is_not_the_same_any_more() {
    let first = ring(&[event(1)], 5, 0);
    let executions = |row: &NativeRow, count| replace(row, &[("execution_count", Val::Int(count))]);
    for (second, is_same) in [
        (first.clone(), true),
        (ring(&[event(1), event(2)], 6, 0), true),
        (executions(&first, 4), false),
        (executions(&ring(&[event(1)], 4, 0), 5), false),
        (dropped(&first, "dropped_event_count"), false),
    ] {
        let replies = [configuration(), first.clone(), second].map(|row| Ok(vec![row]));
        let mut io = FakeRead::new(replies.into());
        let mut session = ConfiguredSession::probe(&mut io).await.unwrap().unwrap();
        let window = (at(FROM), at(UNTIL));
        assert_eq!(session.ring(&mut io, "db", window).await.unwrap().events.len(), 1);
        let again = session.ring(&mut io, "db", window).await.map(|_| ());
        let stopped = again.err().map(|failure| CollectionStop::from_error(&failure.error));
        assert_eq!(stopped, (!is_same).then_some(CollectionStop::SourceChanged));
    }
}

/// The list of the newest deadlocks has none from before the session began. Whoever looks further back has to see that.
#[tokio::test]
async fn the_newest_deadlocks_go_back_to_the_beginning_of_the_session() {
    let began = "2020-01-01T05:00:00.1533333Z";
    for (from, unread) in [("2020-01-01T04:00:00Z", Some(began)), (began, None), (FROM, None)] {
        let mut io = FakeRead::new(vec![Ok(vec![configuration()]), Ok(vec![target(&[event(1)])])]);
        let (newest, _) = read_with_parser(&mut io, "db", (at(from), at(UNTIL))).await.unwrap();
        assert_eq!(newest.events.len(), 1);
        assert_eq!(newest.unread, unread.map(|time| UnreadLog::Before { time: utc(at(time)) }), "since {from}");
    }
}
