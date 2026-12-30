use super::fixture::{
    azure_database, database_ring, database_session, error_xml, newest_events, sys_health_config, xel_row,
};
use super::*;
use crate::instance::fixture::{azure_metadata, epoch, metadata};
use crate::native_failures::extended_events::MssqlExtendedEventKind;
use crate::row::{Val, replace};
use crate::scan::areas::native_failures::collect_from;
use crate::session::SqlServerSession;
use crate::session::scripted::{FakeRead, refusal};
use culprit_model::{SourceState, coverage::UnreadLog};

fn attention_xml(at: &str, sql: &str) -> String {
    format!(
        "<event name=\"attention\" package=\"sqlserver\" timestamp=\"{at}\"><data name=\"duration\"><value>2500000</value></data><action name=\"session_id\" package=\"sqlserver\"><value>59</value></action><action name=\"client_app_name\" package=\"sqlserver\"><value>checkout-api</value></action><action name=\"sql_text\" package=\"sqlserver\"><value>{sql}</value></action></event>"
    )
}

#[tokio::test]
async fn identical_events_of_one_buffer_stay_distinct_and_a_filtered_session_is_never_complete() {
    let config = sys_health_config();
    let at = "2026-10-11T12:00:00.1234567Z";
    let identical = attention_xml(at, "SELECT 'secret-literal' WHERE order_id = 42");
    let file = "/var/opt/mssql/log/system_health_0_100.xel";
    let error = |time: &str, number, severity| xel_row(file, 1024, time, &error_xml(time, number, severity, false));
    let rows = vec![
        xel_row(file, 512, at, &identical),
        xel_row(file, 512, at, &identical),
        error("2026-10-11T12:00:00.2234567Z", 701, 17),
        error("2026-10-11T12:00:00.3234567Z", 1222, 16),
    ];
    let read = async |limit| {
        let replies = vec![Ok(vec![config.clone()]), Ok(vec![newest_events(4)]), Ok(rows.clone())];
        let mut io = FakeRead::new(replies);
        let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
        let batch = target.failures(&mut io, room(limit), &mut None).await.unwrap();
        assert!(io.calls.iter().all(|call| !call.sql.contains("dm_xe_session_targets")));
        batch
    };
    let whole = read(10).await;
    assert_eq!(whole.observations.len(), 4);
    assert_ne!(whole.observations[0].position, whole.observations[1].position);
    let attention = MssqlExtendedEventKind::Attention { native_duration: Some("2500000".into()) };
    assert!(whole.observations[..2].iter().all(|event| event.kind == attention));
    assert!(!serde_json::to_string(&whole.observations).unwrap().contains("secret-literal"));
    assert!(whole.complete_scope && !whole.truncated && !whole.has_row_gap);

    let cut = read(3).await;
    assert_eq!(cut.observations.len(), 3);
    assert!(cut.truncated && !cut.complete_scope, "a read that left out an event has only a part");

    // Predicated session (default system_health behavior) stays partial even when every returned row is read.
    let predicated_config = replace(&config, &[("has_event_predicate", Val::Int(1))]);
    let mut io_pred = FakeRead::new(vec![Ok(vec![predicated_config]), Ok(vec![newest_events(0)])]);
    let predicated_target = SystemHealthEventTarget::read(&mut io_pred).await.unwrap();
    let empty_predicated = predicated_target.failures(&mut io_pred, room(10), &mut None).await.unwrap();
    assert!(!empty_predicated.complete_scope, "filtered system_health must never claim complete absence");
}

#[tokio::test]
async fn a_full_answer_keeps_the_newest_failures_and_leaves_out_the_oldest() {
    let file = "/var/opt/mssql/log/system_health_0_100.xel";
    let row = |offset: i64, second: u32| {
        let at = format!("2026-10-11T12:00:0{second}.0000000Z");
        xel_row(file, offset, &at, &error_xml(&at, 701, 17, false))
    };
    // The server sends the newest that fit, in any order: here three events in the buffer 1024 and two in the buffer 512.
    let events = [row(512, 1), row(512, 2), row(1024, 3), row(1024, 4), row(1024, 5)];
    for (limit, seconds, truncated) in
        [(2, vec![4, 5], true), (3, vec![3, 4, 5], true), (4, vec![2, 3, 4, 5], true), (5, vec![1, 2, 3, 4, 5], false)]
    {
        let mut sent = events[events.len().saturating_sub(limit + 1)..].to_vec();
        sent.rotate_left(1);
        let border = newest_events(events.len() as i64);
        let mut io = FakeRead::new(vec![Ok(vec![sys_health_config()]), Ok(vec![border]), Ok(sent)]);
        let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
        let batch = target.failures(&mut io, room(limit), &mut None).await.unwrap();
        let kept: Vec<_> = batch.observations.iter().map(|event| event.timestamp.clone().unwrap()).collect();
        let expected: Vec<_> = seconds.iter().map(|second| format!("2026-10-11T12:00:0{second}.0000000Z")).collect();
        assert_eq!(kept, expected, "{limit}");
        assert_eq!((batch.truncated, batch.complete_scope), (truncated, !truncated), "{limit}");
    }
}

fn room(events: usize) -> Room {
    Room { events, ..Room::of(&bounded_budget(&CollectionBudget::default())) }
}

/// What the server sends of its events, of which the newest comes first. It does with them what the statement says.
fn sent(events: &[NativeRow], room: Room) -> Vec<NativeRow> {
    let bytes = |xml: &str| xml.encode_utf16().count() as i64 * 2;
    let mut sent = 0;
    let texts = events.iter().take(room.events + 1).map(|event| {
        let mut xml = text(event, "event_xml").unwrap();
        if bytes(&xml) > room.largest() {
            xml = xml.chars().take(8_000).collect();
        }
        sent += bytes(&xml);
        replace(event, &[("event_xml", if sent <= room.text_bytes { Val::Text(xml) } else { Val::Null })])
    });
    texts.collect()
}

/// One of the failures of a flood: so many seconds before noon, with a statement of so many characters.
fn failure(seconds: u32, statement: &str) -> NativeRow {
    let at = format!("2026-10-11T11:{:02}:{:02}.1000000Z", 59 - seconds / 60, 59 - seconds % 60);
    let action = format!("<action name=\"sql_text\" package=\"sqlserver\"><value>{statement}</value></action></event>");
    let xml = error_xml(&at, 1222, 16, false).replace("</event>", &action);
    xel_row("/var/opt/mssql/log/system_health_0_100.xel", 512, &at, &xml)
}

fn time(event: &NativeRow) -> String {
    text(event, "timestamp_utc").unwrap()
}

#[tokio::test]
async fn many_failures_with_long_statements_leave_out_the_oldest_and_say_since_when_the_list_is_complete() {
    let budget = bounded_budget(&CollectionBudget::default());
    let room = Room::of(&budget);
    for character in ["x", "漢"] {
        let events: Vec<_> = (0..200).map(|seconds| failure(seconds, &character.repeat(8_000))).collect();
        let border = replace(&newest_events(200), &[("oldest", Val::Text("2026-10-11T11:57:51.1000000".into()))]);
        let replies = vec![Ok(vec![sys_health_config()]), Ok(vec![border]), Ok(sent(&events, room))];
        let mut io = FakeRead::new(replies).with_answer_limit(budget.page_bytes);
        let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
        let batch = target.failures(&mut io, room, &mut None).await.unwrap();
        let kept = batch.observations.len();
        assert!((100..MAX_EVENT_ROWS).contains(&kept), "{character}: {kept}");
        let expected: Vec<_> = events[..kept].iter().rev().map(time).collect();
        let times: Vec<_> = batch.observations.iter().map(|event| event.timestamp.clone().unwrap()).collect();
        assert_eq!(times, expected, "the newest stay");
        let oldest = canonical_time(&expected[0]).unwrap();
        assert_eq!(batch.unread, Some(UnreadLog::Before { time: oldest }));
        assert!(!batch.complete_scope && !batch.has_row_gap);
        assert_eq!(io.calls[2].parameters.last(), Some(&SqlParameter::Integer(room.text_bytes)));
    }
}

/// The one that fails is often the one with a very long statement: the server has no memory left to compile it.
#[tokio::test]
async fn a_failure_whose_statement_is_too_long_stays_in_the_list_without_it() {
    let deadlock = |seconds: u32, statement: &str| {
        let at = time(&failure(seconds, ""));
        let process = format!("<process id=\"a\"><inputbuf>{statement}</inputbuf></process>");
        let graph = format!("<deadlock><process-list>{process}</process-list></deadlock>");
        let xml = format!(
            "<event name=\"xml_deadlock_report\" package=\"sqlserver\" timestamp=\"{at}\"><data name=\"xml_report\"><value>{graph}</value></data></event>"
        );
        xel_row("/var/opt/mssql/log/system_health_0_100.xel", 512, &at, &xml)
    };
    for characters in [70_000, 100_000, 200_000] {
        let long = "x".repeat(characters);
        let events = [failure(0, "SELECT 1"), failure(1, &long), deadlock(2, &long), failure(3, "SELECT 2")];
        let replies = vec![Ok(vec![sys_health_config()]), Ok(vec![newest_events(4)]), Ok(sent(&events, room(10)))];
        let mut io = FakeRead::new(replies);
        let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
        let batch = target.failures(&mut io, room(10), &mut None).await.unwrap();
        let mut found = batch.observations.clone();
        found.sort_by_key(|event| std::cmp::Reverse(event.timestamp.clone()));
        let times: Vec<_> = found.iter().map(|event| event.timestamp.clone().unwrap()).collect();
        assert_eq!(times, events.each_ref().map(time), "{characters}: each one says when it happened");
        assert!(!batch.has_row_gap && batch.unread.is_none(), "{characters}: none is missing");
        let [newest, long, deadlock, _] = found.as_slice() else { panic!("{found:?}") };
        let too_long = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
        assert!(matches!(long.kind, MssqlExtendedEventKind::ErrorReported { number: 1222, severity: 16, .. }));
        assert!(matches!(deadlock.kind, MssqlExtendedEventKind::DeadlockReport { graphs: 1 }));
        assert_eq!((&long.statement, &deadlock.statement), (&too_long, &too_long));
        assert!(matches!(newest.statement, DefinitionPayload::Available { .. }));
    }
}

#[test]
fn an_event_that_nobody_can_read_is_no_failure() {
    let at = Some("2026-10-11T11:59:59.1000000Z");
    for broken in ["", "<event", "<event name=\"error_reported\" package=\"sqlserver\">", "<event>x</event>"] {
        assert_eq!(decode_single_event(broken, at, 0), None, "{broken}");
    }
}

/// Half a character at the end of one text costs the whole answer: the driver refuses it.
#[test]
fn the_beginning_of_an_event_never_ends_within_a_character() {
    let sql = system_health_events_sql();
    assert_eq!(sql.matches("LEFT(x.event_data").count(), 1);
    assert!(sql.contains("LEFT(x.event_data COLLATE Latin1_General_100_CI_AS_SC,"), "{sql}");
}

#[tokio::test]
async fn a_long_statement_in_the_ring_of_a_database_costs_no_failure() {
    let events = [failure(2, "SELECT 1"), failure(1, &"x".repeat(70_000)), failure(0, "SELECT 2")];
    let xml: String = events.iter().map(|event| text(event, "event_xml").unwrap()).collect();
    let xml = format!("<RingBufferTarget truncated=\"0\" eventCount=\"3\" droppedCount=\"0\">{xml}</RingBufferTarget>");
    let ring = [("target_bytes", Val::Int(xml.len() as i64 * 2)), ("target_xml", Val::Text(xml))];
    let ring = replace(&database_ring(), &ring);
    let mut io = FakeRead::new(vec![Ok(vec![azure_database()]), Ok(vec![database_session()]), Ok(vec![ring])]);
    let database = database_identity::read_azure(&mut io).await.unwrap();
    let frame = read_database_session(&mut io, &database, "azure.fixture.invalid", 1433, room(10)).await.unwrap().frame;
    let times: Vec<_> = frame.observations.iter().map(|event| event.timestamp.clone().unwrap()).collect();
    assert_eq!(times, events.each_ref().map(time));
    let without: Vec<_> = frame.observations.iter().map(|event| event.statement.digest().is_none()).collect();
    assert_eq!(without, [false, true, false]);
    assert!(frame.complete_scope);
}

/// `mssql.system-health-deadlocks` reads the same files and opens the incident, with both sides.
#[tokio::test]
async fn a_deadlock_in_the_files_of_a_server_is_listed_and_opens_no_second_incident() {
    use crate::{deadlock_history::reads::database::fixture::event, native_failures::extended_events::incident_weight};
    let file = "/var/opt/mssql/log/system_health_0_100.xel";
    let [graph_at, error_at, memory_at] =
        ["1533333", "1600000", "1700000"].map(|at| format!("2020-01-01T06:00:30.{at}Z"));
    let graph = event(1).replace("database_xml_deadlock_report", "xml_deadlock_report");
    let (error, memory) = (error_xml(&error_at, 1205, 13, false), error_xml(&memory_at, 701, 17, false));
    let events = [(&graph_at, &graph), (&error_at, &error), (&memory_at, &memory)];
    let rows = events.map(|(at, xml)| xel_row(file, 512, at, xml)).into();
    let mut io = FakeRead::new(vec![Ok(vec![sys_health_config()]), Ok(vec![newest_events(3)]), Ok(rows)]);
    let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
    let batch = target.failures(&mut io, room(10), &mut None).await.unwrap();
    assert_eq!(batch.observations.len(), 3, "the report lists all of them");
    let opens: Vec<_> = batch.observations.iter().map(|event| incident_weight(event).is_some()).collect();
    assert_eq!(opens, [false, false, true]);
}

/// The session `culprit_deadlocks` is optional too, so its place is empty, taken by one that Culprit can't read, or good.
#[tokio::test]
async fn a_deadlock_of_a_database_opens_its_incident_once() {
    use crate::deadlock_history::reads::database::fixture::{configuration, event};
    use crate::native_failures::extended_events::incident_weight;
    let lost = error_xml("2020-01-01T06:00:30.1600000Z", 1205, 13, false);
    let ring = format!(
        "<RingBufferTarget truncated=\"0\" eventCount=\"2\" droppedCount=\"0\">{}{lost}</RingBufferTarget>",
        event(1)
    );
    let bytes = ("target_bytes", Val::Int(ring.len() as i64 * 2));
    let ring = replace(&database_ring(), &[bytes, ("target_xml", Val::Text(ring))]);
    let too_large = replace(&configuration(), &[("memory_kib", Val::Int(4_096))]);
    let without_graphs = replace(&database_session(), &[("has_deadlock_report", Val::Int(0))]);
    for (session, others, opens) in [
        (database_session(), Ok(vec![configuration()]), [false, false]),
        (database_session(), Ok(vec![]), [true, false]),
        (database_session(), Ok(vec![too_large]), [true, false]),
        (database_session(), Err(refusal(ErrorCode::PermissionDenied, 300)), [true, false]),
        // Nothing says that this session records the graph of every deadlock.
        (without_graphs, Ok(vec![]), [true, true]),
    ] {
        let mut io = FakeRead::new(vec![Ok(vec![azure_database()]), Ok(vec![session]), Ok(vec![ring.clone()]), others]);
        let database = database_identity::read_azure(&mut io).await.unwrap();
        let read = read_database_session(&mut io, &database, "azure.fixture.invalid", 1433, room(10)).await;
        let events = read.unwrap().frame.observations;
        assert_eq!(events.len(), 2, "the report lists both");
        assert_eq!([0, 1].map(|at| incident_weight(&events[at]).is_some()), opens);
        assert_eq!(io.calls.len(), 4);
    }
}

#[tokio::test]
async fn the_ring_of_a_database_keeps_its_newest_failures() {
    let budget = bounded_budget(&CollectionBudget::default());
    let events: Vec<_> = (0..200).rev().map(|seconds| failure(seconds, &"x".repeat(4_000))).collect();
    let xml: String = events.iter().map(|event| text(event, "event_xml").unwrap()).collect();
    let xml =
        format!("<RingBufferTarget truncated=\"0\" eventCount=\"200\" droppedCount=\"0\">{xml}</RingBufferTarget>");
    let bytes = ("target_bytes", Val::Int(xml.len() as i64 * 2));
    let ring = replace(&database_ring(), &[bytes, ("target_xml", Val::Text(xml))]);
    let replies = vec![Ok(vec![azure_database()]), Ok(vec![database_session()]), Ok(vec![ring])];
    let mut io = FakeRead::new(replies).with_answer_limit(budget.page_bytes);
    let database = database_identity::read_azure(&mut io).await.unwrap();
    let room = Room::of(&budget);
    let frame = read_database_session(&mut io, &database, "azure.fixture.invalid", 1433, room).await.unwrap().frame;
    let times: Vec<_> = frame.observations.iter().map(|event| event.timestamp.clone().unwrap()).collect();
    let expected: Vec<_> = events[200 - MAX_EVENT_ROWS..].iter().map(time).collect();
    assert_eq!(times, expected);
    assert_eq!(frame.unread, Some(UnreadLog::Before { time: canonical_time(&expected[0]).unwrap() }));
    assert!(!frame.complete_scope);
}

#[tokio::test]
async fn a_flooded_server_gives_its_newest_failures_and_says_how_far_back_they_go() {
    let file = "/var/opt/mssql/log/system_health_0_100.xel";
    let at = "2026-10-11T12:00:05.0000000Z";
    let event = xel_row(file, 2048, at, &error_xml(at, 701, 17, false));
    let before = |time: &str| Some(UnreadLog::Before { time: canonical_time(time).unwrap() });
    let oldest = || ("oldest", Val::Text("2026-10-11T12:00:04.0000000".into()));
    let since = || ("read_since", Val::Text("2026-10-11T11:00:00.0000000Z".into()));
    for (found, changed, events, unread) in [
        // One more than fits: the time of the oldest that stays.
        (2, vec![oldest(), ("buffer_before", Val::Int(1024))], 2, before(at)),
        // All of the files that were read fit, but there was no time for an older one.
        (1, vec![since()], 1, before("2026-10-11T11:00:00.0000000Z")),
        (0, vec![since()], 0, before("2026-10-11T11:00:00.0000000Z")),
        // The newest file alone takes too long.
        (
            0,
            vec![("path", Val::Null), ("unread_file", Val::Text(file.into())), ("unread_bytes", Val::Int(104_857_600))],
            0,
            Some(UnreadLog::NewestFile { file: file.into(), bytes: 104_857_600 }),
        ),
        // Everything was read.
        (1, vec![], 1, None),
        (0, vec![], 0, None),
    ] {
        let border = replace(&newest_events(found), &changed);
        let sent = vec![event.clone(); events];
        let mut io = FakeRead::new(vec![Ok(vec![sys_health_config()]), Ok(vec![border]), Ok(sent)]);
        let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
        let batch = target.failures(&mut io, room(1), &mut None).await.unwrap();
        assert_eq!(batch.unread, unread);
        assert_eq!(batch.observations.len(), events.min(1));
        assert_eq!((batch.truncated, batch.complete_scope), (unread.is_some(), unread.is_none()));
        assert_eq!(io.calls.len(), if events == 0 { 2 } else { 3 }, "without an event there is no text to fetch");
        if found == 2 {
            let [.., SqlParameter::Text(path), SqlParameter::Integer(buffer), SqlParameter::Text(from), _, _] =
                io.calls[2].parameters.as_slice()
            else {
                panic!("{:?}", io.calls[2].parameters)
            };
            assert_eq!((path.as_str(), *buffer, from.as_str()), (file, 1024, "2026-10-11T12:00:04.0000000"));
        }
    }
    // Without a list of the files nobody knows which one takes too long, or its size.
    let unknown = replace(&newest_events(0), &[("unread_file", Val::Text("/log/system_health_*.xel".into()))]);
    let mut io = FakeRead::new(vec![Ok(vec![sys_health_config()]), Ok(vec![unknown])]);
    let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
    let error = target.failures(&mut io, room(1), &mut None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
}

#[test]
fn each_kind_of_failure_is_asked_for_by_its_own_name() {
    let (times, texts) = (newest_events_sql(), system_health_events_sql());
    assert!(times.contains("CHOOSE(@kind,N'error_reported',N'attention',N'xml_deadlock_report')"), "{times}");
    assert!(times.contains("WHERE object_name=@name"), "{times}");
    for name in ["error_reported", "attention", "xml_deadlock_report"] {
        assert_eq!(texts.matches(&format!("WHERE object_name=N'{name}'")).count(), 1, "{texts}");
    }
    for sql in [&times, &texts] {
        // For a list of names SQL Server decodes every event of every file, and 50 MB of them already took longer than
        // the second that the read has.
        assert!(!sql.contains(" IN ("), "{sql}");
    }
    // Reading a full file at once can take longer than that second, and then nothing of it would be left.
    assert!(times.contains("SELECT TOP (@step)"), "{times}");
    assert!(times.contains("WHILE @kind<=3 AND SYSUTCDATETIME()<DATEADD(ms,700,@started)"), "{times}");
    // Sorting all events with their text would write tens of megabytes to tempdb, so the first pass must not have it.
    assert!(!times.contains("event_data"), "{times}");
}

#[test]
fn the_newest_events_are_found_without_query_memory() {
    let (times, texts) = (newest_events_sql(), system_health_events_sql());
    // Events of the same millisecond can be more than fit, and then the newest must stay. The key has them in that order.
    assert!(texts.contains("PRIMARY KEY(timestamp_utc,event)"), "{texts}");
    assert!(texts.ends_with("FROM @found f ORDER BY f.timestamp_utc DESC OPTION(MAXDOP 1)"), "{texts}");
    assert!(times.contains("PRIMARY KEY(path,kind,file_offset,event),UNIQUE(timestamp_utc,event)"), "{times}");
    // Each of these made the server sort: an order that no key has, the largest value in a condition, and an unknown
    // number of rows for a table with a key.
    assert_eq!(times.matches("ORDER BY").count(), 1, "{times}");
    assert_eq!(texts.matches("ORDER BY").count(), 2, "{texts}");
    assert!(texts.contains("OVER(ORDER BY f.timestamp_utc DESC,f.event DESC ROWS UNBOUNDED PRECEDING)"), "{texts}");
    let filled = times.matches("INSERT @events SELECT TOP (@").count();
    assert_eq!(
        times.matches("OPTIMIZE FOR(@step=1)").count() + times.matches("OPTIMIZE FOR(@every=1)").count(),
        filled
    );
    assert!(texts.contains("OPTIMIZE FOR(@every=1)"), "{texts}");
}

/// The newest events of a file are its last ones. Only the server can show that this finds them, and these are its limits.
#[test]
fn a_flooded_file_is_read_from_its_end_and_every_step_of_that_looks_at_the_clock() {
    let times = newest_events_sql();
    let read = "FROM sys.fn_xe_file_target_read_file(";
    // Once for a few events of each kind, once for a step, and once for each kind of failure in the parts at the end. All of
    // them go on from the place that they reached, and never begin at the front of a file that an earlier read went through.
    let on = |path: &str, after: &str| {
        format!("{read}@{path},NULL,CASE WHEN @{after} IS NOT NULL THEN @{path} END,@{after})")
    };
    assert_eq!(times.matches(&on("path", "after")).count(), 5, "{times}");
    // The time of the first event since when the list is complete.
    assert_eq!(times.matches(&on("first", "from")).count(), 1, "{times}");
    assert_eq!(times.matches(read).count(), 6, "{times}");
    let loops: Vec<_> = times.lines().filter(|line| line.contains("WHILE ")).collect();
    let [_, of_kinds, of_steps, of_parts] = loops.as_slice() else { panic!("{loops:?}") };
    for steps in [of_kinds, of_steps, of_parts] {
        assert!(steps.contains("SYSUTCDATETIME()") && steps.contains(",@started)"), "{steps}");
    }
    // Many small steps take a busy server longer than a few large ones, and a step that is too large takes all the time.
    assert!(times.contains("@jump=1+CASE WHEN @took<=12 THEN 8*@jump ELSE 100*@jump/@took END"), "{times}");
    // An earlier part is read up to the end of the file, so it takes as long as all the parts behind it.
    assert!(
        of_parts.contains("DATEADD(ms,3*(SELECT SUM(took) FROM @parts WHERE part>=@part),SYSUTCDATETIME())"),
        "{of_parts}"
    );
}

#[tokio::test]
async fn the_files_of_a_new_server_are_found_by_their_bare_name() {
    for (configured, folder, pattern) in [
        ("system_health.xel", "", "system_health_*.xel"),
        ("/var/opt/mssql/log/system_health.xel", "/var/opt/mssql/log/", "system_health_*.xel"),
        (r"D:\Log\system_health.XEL", r"D:\Log\", "system_health_*.XEL"),
        (r"\\files\events\system_health.xel", r"\\files\events\", "system_health_*.xel"),
    ] {
        let config = replace(&sys_health_config(), &[("file_path", Val::Text(configured.into()))]);
        let mut io = FakeRead::new(vec![Ok(vec![config]), Ok(vec![newest_events(0)])]);
        let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
        target.failures(&mut io, room(3), &mut None).await.unwrap();
        let [_, SqlParameter::Text(sent_folder), SqlParameter::Text(sent_pattern), ..] =
            io.calls[1].parameters.as_slice()
        else {
            panic!("{:?}", io.calls[1].parameters)
        };
        assert_eq!((sent_folder.as_str(), sent_pattern.as_str()), (folder, pattern), "{configured}");
    }
    for refused in [
        r"log\system_health.xel",
        "log/system_health.xel",
        "D:system_health.xel",
        "https://files.fixture.invalid/events/system_health.xel",
        "system_*.xel",
        "system_health",
        "system_health.txt",
        ".xel",
        "/var/opt/mssql/log/.xel",
    ] {
        let config = replace(&sys_health_config(), &[("file_path", Val::Text(refused.into()))]);
        let mut io = FakeRead::new(vec![Ok(vec![config])]);
        let error = SystemHealthEventTarget::read(&mut io).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::Unsupported, "{refused}");
    }
}

#[tokio::test]
async fn a_scan_of_a_server_with_failures_stays_within_the_limit_of_its_statements() {
    let at = "2020-01-01T06:00:00.0000000Z";
    let event = xel_row("/var/opt/mssql/log/system_health_0_100.xel", 512, at, &error_xml(at, 701, 17, false));
    let limit = bounded_budget(&CollectionBudget::default()).max_queries;
    let mut io = FakeRead::new(vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![sys_health_config()]),
        Ok(vec![newest_events(1)]),
        Ok(vec![event]),
        Ok(vec![sys_health_config()]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
    ])
    .with_query_limit(limit);
    let (found, coverage) = collect_from(&mut io, "sql.fixture.invalid", 1433).await;
    assert_eq!(found.map(|found| found.observations.len()), Some(1), "{:?}", coverage.outcomes());
}

/// system_health only records some errors, so its list is always a part. Nobody can know that from "partial" alone.
#[tokio::test]
async fn a_scan_says_why_the_list_of_a_filtered_session_is_only_a_part() {
    let filtered = || Ok(vec![replace(&sys_health_config(), &[("has_event_predicate", Val::Int(1))])]);
    let server = || [Ok(vec![metadata()]), Ok(vec![epoch(100)])];
    let answers = server().into_iter().chain([filtered(), Ok(vec![newest_events(0)]), filtered()]).chain(server());
    let (found, coverage) = collect_from(&mut FakeRead::new(answers.collect()), "sql.fixture.invalid", 1433).await;
    assert!(found.is_some_and(|found| found.observations.is_empty()));
    let outcomes = coverage.outcomes();
    let outcome = outcomes.iter().find(|it| it.source == sources::NATIVE_FAILURES.name).unwrap();
    assert_eq!(outcome.state, SourceState::Partial, "no failure in the files doesn't show that nothing failed");
    let words = outcome.reason_text().unwrap();
    assert!(words.contains("because its settings leave some entries out"), "{words}");
}

/// "Permission denied (code 300)" helps nobody. Somebody can only give a right whose name they read.
#[tokio::test]
async fn a_login_without_the_right_reads_its_name_and_never_the_number_of_the_error() {
    let refused = || Err(refusal(ErrorCode::PermissionDenied, 300));
    for before in [vec![], vec![Ok(vec![epoch(100)])]] {
        let answers = [Ok(vec![metadata()])].into_iter().chain(before).chain([refused()]);
        let (found, coverage) = collect_from(&mut FakeRead::new(answers.collect()), "sql.fixture.invalid", 1433).await;
        assert!(found.is_none());
        let outcomes = coverage.outcomes();
        let outcome = outcomes.iter().find(|it| it.source == sources::NATIVE_FAILURES.name).unwrap();
        assert_eq!(outcome.state, SourceState::Unavailable);
        let words = outcome.reason_text().unwrap();
        assert!(words.contains("VIEW SERVER PERFORMANCE STATE") && words.contains("VIEW SERVER STATE"), "{words}");
        let everything = format!("{coverage:?}");
        assert!(!everything.contains("code 300") && !everything.contains("Permission denied"), "{everything}");
    }
}

#[tokio::test]
async fn missing_config_oversized_targets_permissions_and_database_session_guards_never_touch_azure_dl() {
    // Missing configuration -> Unsupported.
    let mut missing = FakeRead::new(vec![Ok(vec![])]);
    assert_eq!(SystemHealthEventTarget::read(&mut missing).await.unwrap_err().code, ErrorCode::Unsupported);

    // Oversized file target -> ByteLimit.
    let oversized = replace(&sys_health_config(), &[("max_file_size_mb", Val::Int(2048))]);
    let mut io_big = FakeRead::new(vec![Ok(vec![oversized])]);
    assert_eq!(
        CollectionStop::from_error(&SystemHealthEventTarget::read(&mut io_big).await.unwrap_err()),
        CollectionStop::ByteLimit
    );

    // Permission denied attaches explicit least-privilege hint without session changes.
    let denied = Error::new(ErrorCode::PermissionDenied, "VIEW SERVER STATE denied");
    let mut io_denied = FakeRead::new(vec![Err(ReadError::Source(denied))]);
    let err = SystemHealthEventTarget::read(&mut io_denied).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(err.hint.is_some());

    // Azure SQL Database missing `culprit_events` returns explicit setup guidance and never queries `dl`.
    let mut io_azure = FakeRead::new(vec![Ok(vec![azure_metadata()]), Ok(vec![azure_database()]), Ok(vec![])]);
    let (_, coverage) = collect_from(&mut io_azure, "azure.fixture.invalid", 1433).await;
    assert_eq!(
        coverage.outcomes().into_iter().find(|o| o.source == sources::NATIVE_FAILURES.name).unwrap().state,
        SourceState::Unavailable
    );
    assert_eq!(
        database_session_required().diagnostic().and_then(|diagnostic| diagnostic.refusal.clone()),
        Some(SourceRefusal::switched_off("EVENT SESSION culprit_events")),
        "the collector names it once and doesn't call it a failure"
    );
    assert!(io_azure.calls.iter().all(|call| !call.sql.contains("'dl'") && !call.sql.contains("N'dl'")));
    assert!(io_azure.calls.iter().any(|call| {
        call.parameters.iter().any(|param| matches!(param, SqlParameter::Text(value) if value == DATABASE_SESSION))
    }));

    // Approved database `culprit_events` ring-buffer exports cleanly with database incarnation + session epoch.
    let mut io_db_ok =
        FakeRead::new(vec![Ok(vec![azure_database()]), Ok(vec![database_session()]), Ok(vec![database_ring()])]);
    let db_context = database_identity::read_azure(&mut io_db_ok).await.unwrap();
    let captured =
        read_database_session(&mut io_db_ok, &db_context, "azure.fixture.invalid", 1433, room(16)).await.unwrap();
    assert!(captured.frame.complete_scope);
    let mut frame = captured.frame;
    frame.redact_statements(io_db_ok.engine().grammar());
    assert_eq!(frame.observations.len(), 1);
    assert!(crate::native_failures::extended_events::permits_unidentified_member(
        &frame.target,
        &frame.partition,
        crate::native_failures::extended_events::MSSQL_DATABASE_EVENTS_SOURCE,
    ));
    let snapshot = crate::native_failures::extended_events::MssqlExtendedEventsSnapshot::from_observations(
        crate::native_failures::extended_events::MSSQL_DATABASE_EVENTS_SOURCE.into(),
        frame.observed_from,
        frame.observed_until,
        None,
        frame.observations,
    )
    .unwrap();
    assert!(snapshot.is_valid());
}
