use super::fixture::{azure_database, database_ring, database_session, error_xml, sys_health_config};
use super::*;
use crate::deadlock_history::reads::one_report::one_report;
use crate::event_files::fixture::{FILE, event_row, file_row};
use crate::event_files::played::{FileServer, Finds, Happened, at as utc_time};
use crate::instance::fixture::{azure_metadata, epoch, metadata};
use crate::native_failures::extended_events::MssqlExtendedEventKind;
use crate::plan_capture::fixture::event_of;
use crate::row::{NativeRow, Val, replace};
use crate::scan::areas::native_failures::collect_from;
use crate::session::SqlServerSession;
use crate::session::scripted::{FakeRead, refusal};
use culprit_model::{SourceState, coverage::UnreadLog};

/// The first read of a server.
async fn read(server: &mut FileServer, room: Room) -> XelEventBatch {
    let target = SystemHealthEventTarget::read(server).await.unwrap();
    target.failures(server, room, &mut List::default()).await.unwrap()
}

fn times(batch: &XelEventBatch) -> Vec<String> {
    batch.observations.iter().map(|event| event.timestamp.clone().unwrap()).collect()
}

#[tokio::test]
async fn identical_events_of_one_buffer_stay_distinct_and_a_filtered_session_is_never_complete() {
    let mut server = FileServer::new("2026-10-11T12:00:01Z");
    let cancelled = utc_time("2026-10-11T12:00:00.1234567Z");
    let identical = Happened::attention(cancelled, "SELECT 'secret-literal' WHERE order_id = 42");
    server.write(vec![identical.clone(), identical]);
    server.write(vec![
        Happened::error(utc_time("2026-10-11T12:00:00.2234567Z"), 701),
        Happened::error(utc_time("2026-10-11T12:00:00.3234567Z"), 1222),
    ]);
    let whole = read(&mut server, room(10)).await;
    assert_eq!(whole.observations.len(), 4);
    assert_ne!(whole.observations[0].position, whole.observations[1].position);
    let attention = MssqlExtendedEventKind::Attention { native_duration: Some("2500000".into()) };
    assert!(whole.observations[..2].iter().all(|event| event.kind == attention));
    assert!(!serde_json::to_string(&whole.observations).unwrap().contains("secret-literal"));
    assert_eq!((whole.why_partial, whole.truncated), (None, false));

    let cut = read(&mut server, room(3)).await;
    assert_eq!(cut.observations.len(), 3);
    assert!(cut.truncated && cut.unread.is_some(), "a read that left out an event says so");

    // Predicated session (default system_health behavior) stays partial even when every returned row is read.
    let mut server = FileServer::new("2026-10-11T12:00:01Z");
    server.begin_file();
    server.configuration = replace(&sys_health_config(), &[("has_event_predicate", Val::Int(1))]);
    let empty_predicated = read(&mut server, room(10)).await;
    assert!(empty_predicated.observations.is_empty());
    let why = Some(WhyPartial::FilteredLog);
    assert_eq!(empty_predicated.why_partial, why, "filtered system_health must never claim complete absence");
}

/// Without one of the three events, an empty list doesn't show that nothing failed.
#[tokio::test]
async fn only_a_session_that_records_all_failures_can_show_that_there_were_none() {
    let filtered = Some(WhyPartial::FilteredLog);
    for (field, says, why) in [
        ("has_event_predicate", 0, None),
        ("has_event_predicate", 1, filtered),
        ("has_error_reported", 0, filtered),
        ("has_attention", 0, filtered),
        ("has_deadlock_report", 0, filtered),
    ] {
        let of = |session: NativeRow| replace(&session, &[(field, Val::Int(says))]);
        let mut server = FileServer::new("2026-10-11T12:00:01Z");
        server.begin_file();
        server.configuration = of(sys_health_config());
        assert_eq!(read(&mut server, room(10)).await.why_partial, why, "a server, {field}");

        let answers = [vec![azure_database()], vec![of(database_session())], vec![database_ring()]].map(Ok);
        let mut io = FakeRead::new(answers.into());
        let database = database_identity::read_azure(&mut io).await.unwrap();
        let answer = read_database_session(&mut io, &database, "azure.fixture.invalid", 1433, room(10)).await;
        assert_eq!(answer.unwrap().frame.why_partial, why, "a database, {field}");
    }
}

#[tokio::test]
async fn a_full_answer_keeps_the_newest_failures_and_leaves_out_the_oldest() {
    let mut server = FileServer::new("2026-10-11T12:00:06Z");
    let failed = |second: u32| Happened::error(utc_time(&format!("2026-10-11T12:00:0{second}Z")), 701);
    server.write(vec![failed(1), failed(2)]);
    server.write(vec![failed(3), failed(4), failed(5)]);
    for (limit, seconds, truncated) in
        [(2, vec![4, 5], true), (3, vec![3, 4, 5], true), (4, vec![2, 3, 4, 5], true), (5, vec![1, 2, 3, 4, 5], false)]
    {
        let batch = read(&mut server, room(limit)).await;
        let expected: Vec<_> = seconds.iter().map(|second| format!("2026-10-11T12:00:0{second}.000Z")).collect();
        assert_eq!(times(&batch), expected, "{limit}");
        assert_eq!(
            (batch.truncated, batch.unread.is_some(), batch.why_partial),
            (truncated, truncated, None),
            "{limit}"
        );
    }
}

fn room(events: usize) -> Room {
    Room { events, ..Room::of(&bounded_budget(&CollectionBudget::default())) }
}

/// One of the failures of a flood: so many seconds before noon, with a statement of so many characters.
fn failure(seconds: u32, statement: &str) -> NativeRow {
    let at = format!("2026-10-11T11:{:02}:{:02}.1000000Z", 59 - seconds / 60, 59 - seconds % 60);
    let action = format!("<action name=\"sql_text\" package=\"sqlserver\"><value>{statement}</value></action></event>");
    let xml = error_xml(&at, 1222, 16, false).replace("</event>", &action);
    event_row(1, 512, &at, &xml)
}

fn time(event: &NativeRow) -> String {
    text(event, "timestamp_utc").unwrap()
}

/// The failures of a flood that ended now, one in a second. Each has a statement of so many characters.
fn flooded(failures: i64, character: &str, characters: usize) -> FileServer {
    let mut server = FileServer::new("2026-10-11T12:00:00Z");
    let ago = |seconds| server.now - chrono::TimeDelta::seconds(seconds);
    let events: Vec<_> = (0..failures)
        .rev()
        .map(|seconds| Happened::statement(ago(seconds), 1222, &character.repeat(characters)))
        .collect();
    for block in events.chunks(20) {
        server.write(block.to_vec());
    }
    server.returning = std::time::Duration::from_micros(100);
    server
}

fn seconds_before_noon(batch: &XelEventBatch) -> Vec<i64> {
    let noon = utc_time("2026-10-11T12:00:00Z");
    times(batch).iter().map(|time| (noon - utc_time(time)).num_seconds()).collect()
}

/// A collector keeps the list of every server in its memory, so its texts have a limit too.
#[tokio::test]
async fn many_failures_with_long_statements_leave_out_the_oldest_and_say_since_when_the_list_is_complete() {
    for character in ["x", "漢"] {
        let mut server = flooded(200, character, 9_000);
        let of_one = read(&mut server, room(1)).await.observations;
        let room = Room { kept_bytes: serde_json::to_vec(&of_one[0]).unwrap().len() * 60 + 30, ..room(MAX_EVENT_ROWS) };
        let batch = read(&mut server, room).await;
        let kept = batch.observations.len() as i64;
        assert_eq!(kept, 60, "{character}");
        assert_eq!(seconds_before_noon(&batch), (0..kept).rev().collect::<Vec<_>>(), "the newest stay");
        let bytes = serde_json::to_vec(&batch.observations).unwrap().len();
        assert!(bytes <= room.kept_bytes + 1_000, "{character}: {bytes}");
        let oldest = canonical_time(&times(&batch)[0]).unwrap();
        assert_eq!(batch.unread, Some(UnreadLog::Before { time: oldest }));
        assert_eq!(batch.why_partial, None, "it has every event since then");
    }
}

/// However long the statements are, the list of a server never takes more than a megabyte of the collector's memory.
#[tokio::test]
async fn the_kept_failures_of_a_server_have_a_megabyte() {
    let mut server = flooded(200, "SELECT id;", 1_000);
    let target = SystemHealthEventTarget::read(&mut server).await.unwrap();
    let mut list = List::default();
    // One read has no time for all of them.
    for _ in 0..5 {
        target.failures(&mut server, room(MAX_EVENT_ROWS), &mut list).await.unwrap();
    }
    let kept = list.failures().unwrap();
    let bytes = serde_json::to_vec(&kept).unwrap().len();
    assert!((1_000_000..=1_050_000).contains(&bytes), "{} failures have {bytes}", kept.len());
}

/// The room for 128 events without their texts is already more than a small answer has.
#[tokio::test]
async fn a_small_answer_still_has_the_newest_failures() {
    for (page_bytes, at_least) in [(48 * 1024, 4), (128 * 1024, 15), (256 * 1024, 30), (1024 * 1024, 120)] {
        let mut server = flooded(200, "漢", 1_000);
        server.answer_limit = page_bytes as usize;
        let budget = bounded_budget(&CollectionBudget { page_bytes, ..Default::default() });
        let batch = read(&mut server, Room::of(&budget)).await;
        // Older ones are there too, but with others missing between them.
        let whole = seconds_before_noon(&batch).into_iter().rev().zip(0..).take_while(|(it, nth)| it == nth).count();
        assert!(whole >= at_least, "{page_bytes}: {whole}");
    }
}

/// One time can have an error, a cancelled statement and a deadlock, each kind in another block. Only one owner gives them
/// an order, so the list is the same wherever it is cut, and says since when it is complete.
#[tokio::test]
async fn failures_of_the_same_time_stay_in_their_order_wherever_the_list_is_cut() {
    let [before, at, after] = [4, 5, 6].map(|second| utc_time(&format!("2026-10-11T12:00:0{second}Z")));
    let mut server = FileServer::new("2026-10-11T12:00:07Z");
    server.write(vec![Happened::deadlock(at, "SELECT 1"), Happened::attention(at, "SELECT 1")]);
    server.write(vec![Happened::error(at, 2), Happened::error(before, 1), Happened::error(at, 3)]);
    server.write(vec![Happened::error(after, 4)]);
    let order = ["error 4", "deadlock", "attention", "error 3", "error 2", "error 1"];
    let everything = read(&mut server, room(10)).await;
    assert_eq!(everything.unread, None);
    let bytes: Vec<_> =
        everything.observations.iter().rev().map(|event| serde_json::to_vec(event).unwrap().len()).collect();
    for fits in 1..=order.len() {
        let by_rows = room(fits);
        let by_bytes = Room { kept_bytes: bytes[..fits].iter().sum::<usize>() + 10, ..room(10) };
        for room in [by_rows, by_bytes] {
            let batch = read(&mut server, room).await;
            let kept = batch.observations.iter().rev().map(|event| match event.kind {
                MssqlExtendedEventKind::ErrorReported { number, .. } => format!("error {number}"),
                MssqlExtendedEventKind::Attention { .. } => "attention".to_owned(),
                _ => "deadlock".to_owned(),
            });
            assert_eq!(kept.collect::<Vec<_>>(), order[..fits], "{room:?}");
            let since = |at| Some(UnreadLog::Before { time: utc(at) });
            let complete = [after, after, after, after, at].map(since);
            assert_eq!(batch.unread, complete.get(fits - 1).cloned().flatten(), "{room:?}");
        }
    }
}

/// The one that fails is often the one with a very long statement: the server has no memory left to compile it.
#[tokio::test]
async fn a_failure_whose_statement_is_too_long_stays_in_the_list_without_it() {
    for characters in [70_000, 100_000, 200_000] {
        let long = "x".repeat(characters);
        let at = [3, 2, 1, 0].map(|seconds| utc_time("2026-10-11T12:00:00Z") - chrono::TimeDelta::seconds(seconds));
        let mut server = FileServer::new("2026-10-11T12:00:01Z");
        server.write(vec![
            Happened::statement(at[0], 1222, "SELECT 2"),
            Happened::deadlock(at[1], &long),
            Happened::statement(at[2], 1222, &long),
            Happened::statement(at[3], 1222, "SELECT 1"),
        ]);
        let batch = read(&mut server, room(10)).await;
        assert_eq!(
            times(&batch),
            at.map(|at| utc(at).replace(".000000000Z", ".000Z")),
            "{characters}: each one says when it happened"
        );
        assert!(batch.why_partial.is_none() && batch.unread.is_none(), "{characters}: none is missing");
        let [_, deadlock, long, newest] = batch.observations.as_slice() else { panic!("{batch:?}") };
        let too_long = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
        assert!(matches!(long.kind, MssqlExtendedEventKind::ErrorReported { number: 1222, severity: 16, .. }));
        assert!(matches!(deadlock.kind, MssqlExtendedEventKind::DeadlockReport { graphs: 1 }));
        assert_eq!((&long.statement, &deadlock.statement), (&too_long, &too_long));
        assert!(matches!(newest.statement, DefinitionPayload::Available { .. }));
    }
}

/// The read for deadlocks has them all. This list names how many there are, also of a report that is too long for it.
#[tokio::test]
async fn a_report_says_how_many_deadlocks_it_has_even_if_it_is_too_long() {
    for deadlocks in [2, 10, 200] {
        let at = utc_time("2026-10-11T12:00:00Z");
        let mut server = FileServer::new("2026-10-11T12:00:01Z");
        let xml = event_of(&utc(at), &one_report(0..deadlocks));
        server.write(vec![Happened { xml, ..Happened::deadlock(at, "") }]);
        let batch = read(&mut server, room(10)).await;
        let [report] = batch.observations.as_slice() else { panic!("{batch:?}") };
        assert_eq!(report.kind, MssqlExtendedEventKind::DeadlockReport { graphs: deadlocks as u32 });
        let title = crate::native_failures::deadlock_title(deadlocks as u32).render();
        assert_eq!(title, format!("Native report with {deadlocks} deadlocks recorded"));
    }
}

/// Something failed, and nobody can say what. Alone, that isn't an empty log.
#[tokio::test]
async fn an_event_that_nobody_can_read_is_told_as_a_gap() {
    let at = [1, 0].map(|seconds| utc_time("2026-10-11T12:00:00Z") - chrono::TimeDelta::seconds(seconds));
    let broken = || Happened { xml: "<event".into(), ..Happened::error(at[0], 1) };
    for others in [vec![], vec![Happened::error(at[1], 2)]] {
        let mut server = FileServer::new("2026-10-11T12:00:01Z");
        let known = others.len();
        server.write([vec![broken()], others].concat());
        let batch = read(&mut server, room(10)).await;
        assert_eq!((batch.observations.len(), batch.unread), (known, None));
        assert_eq!(batch.why_partial, Some(WhyPartial::NotUnderstood));
    }
}

#[test]
fn an_event_that_nobody_can_read_is_no_failure() {
    let at = Some("2026-10-11T11:59:59.1000000Z");
    for broken in ["", "<event", "<event name=\"error_reported\" package=\"sqlserver\">", "<event>x</event>"] {
        assert_eq!(decode_single_event(broken, at, 0), None, "{broken}");
    }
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
    assert!(frame.coverage().fully_observed());
}

/// A ring with more events than its session may have, one that dropped some, and an event without its number: something can
/// be missing there, and nobody knows what. Failures without their time are only a gap if there is no room for all of them.
/// Then nobody can say since when the read has them.
#[tokio::test]
async fn whatever_nobody_can_read_of_the_ring_of_a_database_is_a_gap() {
    let failed = failure(0, "SELECT 1");
    let one = text(&failed, "event_xml").unwrap();
    let without_a_number = one.replace("error_number", "number");
    let without_a_time = one.replace(&format!(" timestamp=\"{}\"", time(&failed)), "");
    let not_understood = Some(WhyPartial::NotUnderstood);
    for (events, dropped, most, listed, why) in [
        (one.repeat(3), 0, 10, 3, None),
        (one.repeat(3), 0, 2, 2, None),
        (one.repeat(3), 1, 10, 3, not_understood),
        (one.repeat(MAX_DATABASE_EVENTS + 1), 0, 300, MAX_DATABASE_EVENTS, not_understood),
        (one.clone() + &without_a_number, 0, 10, 1, not_understood),
        (without_a_time.repeat(3), 0, 10, 3, None),
        (without_a_time.repeat(3), 0, 2, 2, not_understood),
    ] {
        let xml = format!("<RingBufferTarget truncated=\"0\" droppedCount=\"{dropped}\">{events}</RingBufferTarget>");
        let ring = [("target_bytes", Val::Int(xml.len() as i64 * 2)), ("target_xml", Val::Text(xml))];
        let answers = [azure_database(), database_session(), replace(&database_ring(), &ring)];
        let mut io = FakeRead::new(answers.map(|row| Ok(vec![row])).into());
        let database = database_identity::read_azure(&mut io).await.unwrap();
        let answer = read_database_session(&mut io, &database, "azure.fixture.invalid", 1433, room(most)).await;
        let frame = answer.unwrap().frame;
        assert_eq!((frame.observations.len(), frame.why_partial), (listed, why), "{dropped} dropped, {events:.200}");
        assert_eq!(frame.unread.is_some(), why.is_none() && listed == most, "{events:.200}");
    }
}

/// `mssql.system-health-deadlocks` reads the same files and opens the incident, with both sides.
#[tokio::test]
async fn a_deadlock_in_the_files_of_a_server_is_listed_and_opens_no_second_incident() {
    use crate::{deadlock_history::reads::database::fixture::event, native_failures::extended_events::incident_weight};
    let [graph_at, error_at, memory_at] =
        ["1533333", "1600000", "1700000"].map(|at| utc_time(&format!("2020-01-01T06:00:30.{at}Z")));
    let graph = event(1).replace("database_xml_deadlock_report", "xml_deadlock_report");
    let failed = |at, number, severity| Happened {
        xml: error_xml(&utc(at), number, severity, false),
        ..Happened::error(at, number)
    };
    let mut server = FileServer::new("2020-01-01T06:01:00Z");
    server.write(vec![
        Happened { xml: graph, ..Happened::deadlock(graph_at, "") },
        failed(error_at, 1205, 13),
        failed(memory_at, 701, 17),
    ]);
    let batch = read(&mut server, room(10)).await;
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
    let replies = vec![Ok(vec![azure_database()]), Ok(vec![database_session()]), Ok(vec![ring.clone()])];
    let mut io = FakeRead::new(replies).with_answer_limit(budget.page_bytes);
    let database = database_identity::read_azure(&mut io).await.unwrap();
    let room = Room::of(&budget);
    let frame = read_database_session(&mut io, &database, "azure.fixture.invalid", 1433, room).await.unwrap().frame;
    let times: Vec<_> = frame.observations.iter().map(|event| event.timestamp.clone().unwrap()).collect();
    let expected: Vec<_> = events[200 - MAX_EVENT_ROWS..].iter().map(time).collect();
    assert_eq!(times, expected);
    assert_eq!(frame.unread, Some(UnreadLog::Before { time: canonical_time(&expected[0]).unwrap() }));
    assert!(!frame.coverage().fully_observed());

    let xml = text(&events[0], "event_xml").unwrap().repeat(3);
    let xml = format!("<RingBufferTarget truncated=\"0\" eventCount=\"3\" droppedCount=\"0\">{xml}</RingBufferTarget>");
    let ring = replace(&ring, &[("target_bytes", Val::Int(xml.len() as i64 * 2)), ("target_xml", Val::Text(xml))]);
    let mut io = FakeRead::new(vec![Ok(vec![azure_database()]), Ok(vec![database_session()]), Ok(vec![ring])]);
    let database = database_identity::read_azure(&mut io).await.unwrap();
    let frame =
        read_database_session(&mut io, &database, "azure.fixture.invalid", 1433, Room { events: 2, ..room }).await;
    let frame = frame.unwrap().frame;
    let next = canonical_time(&time(&events[0]).replace("1000000Z", "1000001Z")).unwrap();
    assert_eq!((frame.observations.len(), frame.unread), (2, Some(UnreadLog::Before { time: next })));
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
        let answers = [vec![config], vec![file_row(FILE)], vec![], vec![], vec![]].map(Ok);
        let mut io = FakeRead::new(answers.into());
        let target = SystemHealthEventTarget::read(&mut io).await.unwrap();
        target.failures(&mut io, room(3), &mut List::default()).await.unwrap();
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
    let mut server = flooded(2_000, "x", 10);
    server.finds = Finds::ByTime;
    server.opening = std::time::Duration::from_millis(1);
    let (found, coverage) = collect_from(&mut server, "sql.fixture.invalid", 1433).await;
    assert_eq!(found.map(|found| found.observations.len()), Some(MAX_EVENT_ROWS), "{:?}", coverage.outcomes());
    let limit = bounded_budget(&CollectionBudget::default()).max_queries;
    assert!((9..=limit).contains(&server.queries()), "{}", server.queries());
}

/// system_health only records some errors, so its list is always a part. Nobody can know that from "partial" alone.
#[tokio::test]
async fn a_scan_says_why_the_list_of_a_filtered_session_is_only_a_part() {
    let mut server = FileServer::new("2020-01-01T06:00:00Z");
    server.begin_file();
    server.configuration = replace(&sys_health_config(), &[("has_event_predicate", Val::Int(1))]);
    let (found, coverage) = collect_from(&mut server, "sql.fixture.invalid", 1433).await;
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
    assert!(captured.frame.coverage().fully_observed());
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
