use super::*;
use crate::deadlock_history::reads::fixture::{FILE, file_end, file_row};
use crate::plan_capture::fixture::{event, event_of, whole_graph};
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;
use culprit_protocol::recipes::ReadUse;

const PATTERN: &str = "/var/opt/mssql/log/system_health_*.xel";
const NAME: &str = "system_health_0_134388425128000000.xel";

/// A deadlock of 11 October 2026 in the block of the file that begins at `offset`.
fn deadlock(time: &str, offset: i64) -> NativeRow {
    let at = format!("2026-10-11T{time}Z");
    replace(&file_row(&at, &event(&at)), &[("file_offset", Val::Int(offset))])
}

fn day(time: &str) -> DateTime<Utc> {
    parse_utc_instant(&format!("2026-10-11T{time}Z")).unwrap()
}

/// The server's answer to one poll, with the end of the file behind all the deadlocks in it.
struct Poll<'a> {
    answer: Vec<NativeRow>,
    epoch: &'a str,
    after: Option<&'a str>,
    window: (&'a str, &'a str),
    deadlocks: usize,
    answer_bytes: u32,
}

impl<'a> Poll<'a> {
    fn new(answer: Vec<NativeRow>, after: Option<&'a str>, window: (&'a str, &'a str)) -> Self {
        let numbered = (1..).zip(answer).map(|(number, row)| match optional_text(&row, "event_path").unwrap() {
            Some(_) => replace(&row, &[("event_number", Val::Int(number))]),
            None => row,
        });
        let answer = numbered.collect();
        Self { answer, epoch: "first start", after, window, deadlocks: 50, answer_bytes: 8 * 1024 * 1024 }
    }

    async fn run(self) -> (Covered, Vec<SqlParameter>) {
        let mut io = FakeRead::new(vec![Ok(self.answer)]);
        let request = Request {
            pattern: PATTERN,
            epoch: self.epoch,
            after: self.after,
            window: (day(self.window.0), day(self.window.1)),
            limits: Limits { deadlocks: self.deadlocks, bytes: 1024 * 1024, answer_bytes: self.answer_bytes },
        };
        let covered = read(&mut io, &request).await.unwrap();
        (covered, io.calls.remove(0).parameters)
    }
}

fn times(covered: &Covered) -> Vec<&str> {
    covered.events.iter().map(|event| &event.at["2026-10-11T".len().."2026-10-11T12:00:00".len()]).collect()
}

fn at(time: &str) -> Option<String> {
    Some(day(time).to_rfc3339())
}

/// SQL Server hands over what it collected after two minutes, so the last poll couldn't have seen this deadlock.
#[tokio::test]
async fn a_deadlock_that_reaches_the_file_115_seconds_late_is_found_by_the_next_poll() {
    let first = Poll::new(vec![deadlock("12:01:00", 1024)], None, ("11:56:00", "12:01:50"));
    let (first, asked) = first.run().await;
    assert_eq!(times(&first), ["12:01:00"], "nothing waits for a deadlock that is there");
    assert!(asked[4..7] == [SqlParameter::Text("".into()), SqlParameter::Integer(-1), SqlParameter::Integer(0)]);

    let late = Poll::new(vec![deadlock("12:00:55", 2048)], first.next.as_deref(), ("11:58:50", "12:02:50"));
    let (second, asked) = late.run().await;
    assert_eq!(times(&second), ["12:00:55"]);
    assert_eq!(asked[4..7], [SqlParameter::Text(NAME.into()), SqlParameter::Integer(512), SqlParameter::Integer(1)]);
    assert_eq!((second.retained_from, second.read_until), (None, None));
}

/// After a restart, the offset means nothing, and the poll goes back by time. The window then reaches into the last one.
#[tokio::test]
async fn a_deadlock_in_two_windows_counts_once_also_after_a_restart_or_when_its_file_is_gone() {
    let known = || deadlock("12:01:00", 1024);
    let (first, _) = Poll::new(vec![known()], None, ("11:56:00", "12:01:50")).run().await;
    let window = ("11:58:50", "12:02:50");
    let answer = || vec![known(), deadlock("12:02:00", 1024)];

    let same = Poll::new(answer(), first.next.as_deref(), window).run().await;
    assert_eq!(times(&same.0), ["12:02:00"]);
    let restarted = Poll { epoch: "second start", ..Poll::new(answer(), first.next.as_deref(), window) }.run().await;
    assert_eq!(times(&restarted.0), ["12:02:00"]);
    let elsewhere = [("file_name", Val::Text("/logs/copied.xel".into())), ("file_offset", Val::Int(4096))];
    let copied = vec![replace(&known(), &elsewhere), deadlock("12:02:00", 1024)];
    let copied = Poll { epoch: "second start", ..Poll::new(copied, first.next.as_deref(), window) }.run().await;
    assert_eq!(times(&copied.0), ["12:02:00"], "a copy of the file has nothing new");
    let no_position = [SqlParameter::Text("".into()), SqlParameter::Integer(-1), SqlParameter::Integer(1)];
    assert_eq!(restarted.1[4..7], no_position, "the time since the last poll is asked for");

    // What is too old for the next window isn't kept.
    let (third, _) =
        Poll::new(vec![file_end(Some(4096), None)], same.0.next.as_deref(), ("11:59:50", "12:30:00")).run().await;
    let position: Position = serde_json::from_str(third.next.as_deref().unwrap()).unwrap();
    assert_eq!((position.after, position.delivered), (Some(4096), vec![]));
}

/// Only a deadlock with the same clocks counts as delivered. If a graph has none, the time of its event decides.
#[tokio::test]
async fn two_deadlocks_of_the_same_sessions_a_minute_apart_both_arrive() {
    let without_clocks = |graph: &str| {
        let graph =
            graph.replace("lasttranstarted=", "not-a-clock=").replace("lastbatchstarted=", "not-a-clock-either=");
        assert!(!graph.contains("started="), "{graph}");
        graph
    };
    let first = whole_graph("A7");
    let next = first.replace("2026-10-11T12:04:", "2026-10-11T12:05:");
    let another_value = whole_graph("B9");
    let found = |time: &str, graph: &str| {
        let at = format!("2026-10-11T{time}Z");
        file_row(&at, &event_of(&at, graph))
    };
    for (first, next, again) in [
        (first.clone(), next.clone(), another_value.clone()),
        (without_clocks(&first), without_clocks(&next), without_clocks(&another_value)),
    ] {
        let known = Poll::new(vec![found("12:05:00", &first)], None, ("12:00:50", "12:05:50")).run().await.0;
        assert_eq!(times(&known), ["12:05:00"]);
        // The server has started again, so the poll goes back by time and finds the first one once more.
        let answer = vec![found("12:05:00", &again), found("12:06:00", &next)];
        let poll = Poll::new(answer, known.next.as_deref(), ("12:02:50", "12:06:50"));
        let both = Poll { epoch: "second start", ..poll }.run().await.0;
        assert_eq!(times(&both), ["12:06:00"], "the first one was there already, whatever its values are");
        let ids: Vec<_> = known.events.iter().chain(&both.events).flat_map(Event::ids).collect();
        assert!(ids.len() == 2 && ids[0] != ids[1], "{ids:?}");
    }
}

/// The driver drops an answer above its own limit as a whole, however many bytes the read may take in all.
#[tokio::test]
async fn one_event_may_take_all_of_an_answer_but_the_place_of_the_next_one() {
    for (answer_bytes, all) in [(8 * 1024 * 1024, 1024 * 1024), (1024 * 1024, event_files::text_bytes(1024 * 1024, 0))]
    {
        let poll = Poll::new(vec![file_end(Some(512), None)], None, ("11:56:00", "12:01:50"));
        let (_, asked) = Poll { answer_bytes, ..poll }.run().await;
        let (largest, room) = (all - 2 * EVENT_AS_TEXT, all - EVENT_AS_TEXT);
        assert_eq!(asked[7..], [largest, 0, room].map(|bytes| SqlParameter::Integer(bytes.into())));
    }
}

/// A server with one file that nobody writes any more, read again and again. It gives out the room of an answer as the
/// statement does.
struct Server {
    /// The block, the time and the text of each deadlock.
    events: Vec<(i64, String, String)>,
    answer_bytes: u32,
    answers: u32,
}

#[async_trait::async_trait]
impl SqlServerSession for Server {
    fn engine(&self) -> culprit_model::Engine {
        crate::test_support::engine()
    }
    fn declared_use(&self) -> ReadUse {
        ReadUse::EVERYTHING
    }
    async fn query(
        &mut self,
        _: &str,
        asked: Vec<SqlParameter>,
        most: usize,
    ) -> std::result::Result<Vec<NativeRow>, ReadError> {
        let [
            SqlParameter::Integer(rows),
            _,
            _,
            _,
            SqlParameter::Text(file),
            SqlParameter::Integer(after),
            _,
            SqlParameter::Integer(largest),
            SqlParameter::Integer(done),
            SqlParameter::Integer(room),
        ] = asked.as_slice()
        else {
            panic!("{asked:?}")
        };
        let (after, done) = if file.is_empty() { (-1, 0) } else { (*after, *done) };
        let behind = (1..).zip(self.events.iter().filter(|(block, ..)| *block > after));
        let mut until = 0;
        let mut waiting: Option<&String> = None;
        let mut sent = Vec::new();
        for (number, (block, at, xml)) in behind.filter(|(number, _)| *number > done).take(*rows as usize) {
            let bytes = xml.encode_utf16().count() as i64 * 2;
            let begins = until;
            until += i64::from(EVENT_AS_TEXT) + if bytes <= *largest { bytes } else { 0 };
            if until > *room {
                waiting = Some(waiting.map_or(at, |before| before.min(at)));
            }
            if begins > *room {
                continue;
            }
            let text = if bytes <= *largest && until <= *room { Val::Text(xml.clone()) } else { Val::Null };
            let start = if after < 0 { Val::Null } else { Val::Int(after) };
            let own = [("event_number", Val::Int(number)), ("file_offset", Val::Int(*block)), ("event_start", start)];
            sent.push(replace(&replace(&file_row(at, xml), &own), &[("event_xml", text)]));
        }
        let ends = ("end_offset", Val::Int(self.events.last().unwrap().0));
        let waiting = ("waiting_from", waiting.map_or(Val::Null, |at| Val::Text(at.clone())));
        if sent.is_empty() {
            sent.push(file_end(None, None));
        }
        let sent: Vec<_> = sent.iter().map(|row| replace(row, &[ends.clone(), waiting.clone()])).collect();
        let bytes: usize = sent.iter().map(NativeRow::value_bytes).sum();
        assert!(bytes <= self.answer_bytes as usize && sent.len() <= most, "the driver would drop {bytes} bytes");
        self.answers += 1;
        Ok(sent)
    }
    fn queries(&self) -> u32 {
        self.answers
    }
    async fn close(&mut self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
}

/// The deadlock of this second. Its text has about so many characters of this kind.
fn sized(second: usize, block: i64, characters: usize, kind: &str) -> (i64, String, String) {
    let clock = format!("{:02}:{:02}", second / 60, second % 60);
    let at = format!("2026-10-11T12:{clock}Z");
    let event = |value: &str| {
        event_of(&at, &whole_graph(value).replace("2026-10-11T12:04:5", &format!("2026-10-11T11:{clock}.5")))
    };
    // The graph has the value six times.
    let text = event(&kind.repeat(characters.saturating_sub(event("").len()) / 6));
    (block, at.clone(), text)
}

/// The times that one read brought, the place where it ended, and since when it says that the log is complete.
type Told = (Vec<String>, (Option<i64>, i64), Option<String>);

/// Reads until nothing is left.
async fn read_all(events: Vec<(i64, String, String)>, answer_bytes: u32) -> Vec<Told> {
    let mut server = Server { events, answer_bytes, answers: 0 };
    let (mut after, mut told, mut ids) = (None, Vec::new(), std::collections::BTreeSet::new());
    loop {
        let request = Request {
            pattern: PATTERN,
            epoch: "first start",
            after: after.as_deref(),
            window: (day("11:56:00"), day("12:59:59")),
            limits: Limits { deadlocks: 50, bytes: 8 * 1024 * 1024, answer_bytes },
        };
        let covered = read(&mut server, &request).await.unwrap();
        assert!(covered.events.iter().flat_map(Event::ids).all(|id| ids.insert(id.to_owned())), "one came twice");
        let position: Position = serde_json::from_str(covered.next.as_deref().unwrap()).unwrap();
        let times: Vec<_> = times(&covered).into_iter().map(str::to_owned).collect();
        told.push((times, (position.after, position.done), covered.retained_from.clone()));
        assert!(told.len() <= server.events.len() + 1, "a read that brings nothing new has to end: {told:?}");
        if covered.read_until.is_none() {
            assert_eq!(ids.len(), told.iter().map(|(times, ..)| times.len()).sum::<usize>());
            return told;
        }
        after = covered.next;
    }
}

#[tokio::test]
async fn a_small_deadlock_fits_into_a_small_answer() {
    for answer_bytes in [32 * 1024, 128 * 1024, 256 * 1024, 4 * 1024 * 1024] {
        for kind in ["x", "漢"] {
            let told = read_all(vec![sized(1, 512, 8 * 1024, kind)], answer_bytes).await;
            assert_eq!(told, [(vec!["12:00:01".to_owned()], (Some(512), 0), None)], "{answer_bytes}");
        }
    }
}

/// Whoever comes behind it must not wait forever.
#[tokio::test]
async fn only_a_deadlock_that_fits_into_no_answer_of_its_own_is_left_out_and_named() {
    let events =
        |characters| vec![sized(1, 512, 4_000, "x"), sized(2, 512, characters, "x"), sized(3, 512, 4_000, "x")];
    let all = |characters| read_all(events(characters), 256 * 1024);
    let times = |told: &[Told]| told.iter().map(|(times, ..)| times.join(" ")).collect::<Vec<_>>();
    // An answer has room for 85,712 characters of one.
    let told = all(85_000).await;
    assert_eq!(times(&told), ["12:00:01", "12:00:02", "12:00:03"]);
    assert_eq!([told[0].1, told[1].1, told[2].1], [(None, 1), (None, 2), (Some(512), 0)]);
    assert!(told.iter().all(|(.., missing)| missing.is_none()));

    let told = all(87_000).await;
    assert_eq!(times(&told), ["12:00:01 12:00:03"]);
    assert_eq!((told[0].1, &told[0].2), ((Some(512), 0), &Some((day("12:00:02") + TICK).to_rfc3339())));
}

/// The answer ends with it, so nothing says where the event behind it is.
#[tokio::test]
async fn the_deadlock_behind_one_that_is_too_large_is_read_although_the_answer_was_full() {
    let events = vec![sized(1, 512, 85_600, "x"), sized(2, 512, 87_000, "x"), sized(3, 512, 4_000, "x")];
    let told = read_all(events, 256 * 1024).await;
    let read: Vec<_> = told.iter().map(|(times, place, _)| (times.join(" "), *place)).collect();
    assert_eq!(read, [("12:00:01".to_owned(), (None, 2)), ("12:00:03".to_owned(), (Some(512), 0))]);
    assert_eq!(told[0].2, Some((day("12:00:02") + TICK).to_rfc3339()));
}

#[tokio::test]
async fn each_read_of_a_crowded_file_begins_with_the_first_deadlock_that_had_no_room() {
    let blocks = [512, 512, 512, 1024, 1024];
    let events = blocks.iter().enumerate().map(|(index, block)| sized(index + 1, *block, 60_000, "x")).collect();
    let told = read_all(events, 256 * 1024).await;
    let expected = [("12:00:01", (None, 1)), ("12:00:02", (None, 2)), ("12:00:03", (Some(512), 0))];
    let expected = expected.into_iter().chain([("12:00:04", (Some(512), 1)), ("12:00:05", (Some(1024), 0))]);
    let expected: Vec<_> = expected.map(|(time, place)| (vec![time.to_owned()], place, None)).collect();
    assert_eq!(told, expected);
}

/// The IDs that a read remembers once took the room of a large one, so a storm of deadlocks lost it for good.
#[tokio::test]
async fn a_large_deadlock_still_fits_after_a_storm_of_small_ones() {
    let mut events: Vec<_> = (0..600).map(|second| sized(second, 512, 0, "x")).collect();
    events.push(sized(600, 512, 600_000, "x"));
    let told = read_all(events, 4 * 1024 * 1024).await;
    let number: usize = told.iter().map(|(times, ..)| times.len()).sum();
    assert_eq!((number, told.last().unwrap().0.last().unwrap().as_str()), (601, "12:10:00"));
    assert!(told.iter().all(|(.., missing)| missing.is_none()));
    let places: Vec<_> = told.iter().map(|(_, place, _)| *place).collect();
    assert_eq!((places[0], places.last()), ((None, 50), Some(&(Some(512), 0))), "within one block it counts them");
}

/// An event that is too old for the answer still counts for the place, because the next read finds it again.
#[test]
fn a_place_behind_a_block_is_only_taken_if_no_other_event_is_between() {
    let found = |number, offset| Found {
        path: FILE.into(),
        start: Some(256),
        number,
        offset,
        at: day("12:00:00"),
        content: Content::NoRoom,
    };
    let place = |next, events: &[(i64, i64)]| {
        let events: Vec<_> = events.iter().map(|(number, offset)| found(*number, *offset)).collect();
        in_front_of(next, &events.iter().collect::<Vec<_>>())
    };
    assert_eq!(place(3, &[(1, 512), (2, 512), (3, 1024)]), (Some(512), 0));
    assert_eq!(place(4, &[(1, 512), (2, 1024), (3, 1024)]), (Some(512), 2), "all of them are done");
    assert_eq!(place(4, &[(1, 512), (2, 512), (4, 1024)]), (Some(256), 3), "nobody knows the block of the third");
    assert_eq!(place(7, &[(5, 512), (7, 1024)]), (Some(256), 6));
    assert_eq!(place(5, &[(5, 512)]), (Some(256), 4));
}

/// The server has thrown away the file with the position, or never opened an older one.
#[tokio::test]
async fn the_time_that_no_file_covers_is_named_and_the_deadlocks_that_are_left_are_still_told() {
    let mut row = deadlock("12:01:00", 1024);
    row = replace(&row, &[("missing_until", Val::Text("2026-10-11T11:59:30Z".into()))]);
    let window = ("11:56:00", "12:01:50");
    let (covered, _) = Poll::new(vec![row], None, window).run().await;
    assert_eq!((times(&covered), covered.retained_from.clone()), (vec!["12:01:00"], at("11:59:30")));

    // A file that begins before the window leaves nothing out, and one that begins after it covers none of it.
    for (missing, expected) in [("11:50:00", None), ("12:30:00", at("12:01:50"))] {
        let missing = format!("2026-10-11T{missing}Z");
        let (covered, _) = Poll::new(vec![file_end(None, Some(&missing))], None, window).run().await;
        assert_eq!((covered.events.len(), covered.retained_from), (0, expected));
    }
}

/// With room for one deadlock, the first poll takes the first one and the next one starts at the other's block.
#[tokio::test]
async fn a_full_answer_is_continued_by_the_next_poll() {
    let all = || vec![deadlock("12:01:00", 1024), deadlock("12:01:01", 2048), deadlock("12:01:02", 3072)];
    let window = ("11:56:00", "12:01:50");
    let one = |answer, after| Poll { deadlocks: 1, ..Poll::new(answer, after, window) };
    let (first, _) = one(all()[..2].to_vec(), None).run().await;
    assert_eq!((times(&first), &first.read_until), (vec!["12:01:00"], &at("12:01:01")));
    let (second, asked) = one(all().split_off(1), first.next.as_deref()).run().await;
    assert_eq!(asked[5], SqlParameter::Integer(1024), "the block of the last deadlock that was taken");
    assert_eq!((times(&second), &second.read_until), (vec!["12:01:01"], &at("12:01:02")));
    let (third, asked) = one(all().split_off(2), second.next.as_deref()).run().await;
    assert_eq!(asked[5], SqlParameter::Integer(2048));
    assert_eq!((times(&third), third.read_until.clone()), (vec!["12:01:02"], None));
}

#[tokio::test]
async fn a_deadlock_without_room_waits_and_one_that_never_fits_is_named_as_unread() {
    let without_text =
        |row: NativeRow, bytes| replace(&row, &[("event_bytes", Val::Int(bytes)), ("event_xml", Val::Null)]);
    let window = ("11:56:00", "12:01:50");
    let answer = vec![deadlock("12:01:00", 1024), without_text(deadlock("12:01:01", 2048), 900_000)];
    let (covered, _) = Poll::new(answer, None, window).run().await;
    assert_eq!((times(&covered), &covered.read_until), (vec!["12:01:00"], &at("12:01:01")));
    let position: Position = serde_json::from_str(covered.next.as_deref().unwrap()).unwrap();
    assert_eq!(position.after, Some(1024));

    let answer = vec![without_text(deadlock("12:01:00", 1024), 2 * 1024 * 1024), deadlock("12:01:01", 2048)];
    let (covered, _) = Poll::new(answer, None, window).run().await;
    assert_eq!((times(&covered), &covered.read_until), (vec!["12:01:01"], &None));
    let past = day("12:01:00") + TICK;
    assert_eq!(covered.retained_from, Some(past.to_rfc3339()));
    // These two filled the rows of the answer, so the file may hold more. The next poll starts at the last one.
    let answer = vec![without_text(deadlock("12:01:00", 1024), 2 * 1024 * 1024), deadlock("12:01:01", 2048)];
    let (covered, _) = Poll { deadlocks: 1, ..Poll::new(answer, None, window) }.run().await;
    assert_eq!((times(&covered), &covered.read_until), (vec!["12:01:01"], &at("12:01:01")));
    let position: Position = serde_json::from_str(covered.next.as_deref().unwrap()).unwrap();
    assert_eq!((position.after, position.delivered.len()), (Some(1024), 1));
}

/// The file isn't in the order of time. A deadlock that got no room can be earlier than one that did, and whoever reads the
/// answer has to learn that everything from there on is still open.
#[tokio::test]
async fn an_answer_is_complete_only_up_to_the_earliest_deadlock_that_got_no_room() {
    let up_to = |waiting: &str| {
        let row = deadlock("12:01:01", 1024);
        replace(&row, &[("waiting_from", Val::Text(format!("2026-10-11T{waiting}Z")))])
    };
    for (waiting, expected) in [("12:01:00", "12:01:00"), ("12:01:30", "12:01:01"), ("12:01:55", "12:01:01")] {
        let (covered, _) = Poll::new(vec![up_to(waiting)], None, ("11:56:00", "12:01:50")).run().await;
        assert_eq!((times(&covered), &covered.read_until), (vec!["12:01:01"], &at(expected)), "{waiting}");
    }
}

/// A deadlock of this second may have others behind it that aren't written yet, so it waits for the next window.
#[tokio::test]
async fn a_deadlock_after_the_window_stays_in_the_file_for_the_next_poll() {
    let answer = || vec![deadlock("12:01:00", 1024), deadlock("12:01:55", 2048)];
    let (first, _) = Poll::new(answer(), None, ("11:56:00", "12:01:50")).run().await;
    assert_eq!((times(&first), &first.read_until), (vec!["12:01:00"], &None));
    let (second, asked) = Poll::new(answer().split_off(1), first.next.as_deref(), ("11:58:50", "12:02:50")).run().await;
    assert_eq!(asked[5], SqlParameter::Integer(1024));
    assert_eq!(times(&second), ["12:01:55"]);
}

/// Without a list of its files, the server reads all of them, and no offset says where to go on.
#[tokio::test]
async fn a_server_that_lists_no_files_is_read_by_time_and_repeats_nothing() {
    let unlisted = |row| replace(&row, &[("end_path", Val::Text(PATTERN.into())), ("end_offset", Val::Null)]);
    let answer = || vec![unlisted(deadlock("12:01:00", 1024))];
    let (first, _) = Poll::new(answer(), None, ("11:56:00", "12:01:50")).run().await;
    assert_eq!(times(&first), ["12:01:00"]);
    let (second, asked) = Poll::new(answer(), first.next.as_deref(), ("11:58:50", "12:02:50")).run().await;
    assert_eq!(asked[4..6], [SqlParameter::Text("".into()), SqlParameter::Integer(-1)]);
    assert!(second.events.is_empty());
}

/// Somebody else's text, or one from an older collector, is no position. The time decides then.
#[tokio::test]
async fn an_unreadable_position_reads_by_time() {
    let (covered, asked) =
        Poll::new(vec![file_end(Some(512), None)], Some("elsewhere"), ("11:56:00", "12:01:50")).run().await;
    assert_eq!(asked[4..7], [SqlParameter::Text("".into()), SqlParameter::Integer(-1), SqlParameter::Integer(1)]);
    assert!(covered.next.unwrap().contains(NAME) && FILE.ends_with(NAME));
}

/// The names carry the time that the server's clock showed. After the clock was set back, a newer file has a lower one.
#[test]
fn two_files_are_opened_at_most_and_only_the_last_written_one_when_their_order_is_unclear() {
    let sql = events_sql();
    let (order, rest) = sql.split_once("IF @start IS NOT NULL").unwrap();
    assert!(order.contains("w.written>DATEADD(minute,5,n.written)"));
    assert!(order.contains("ORDER BY written DESC") && !order.contains("fn_xe_file_target_read_file"));
    assert!(!rest.contains("FROM @files WHERE path="), "a file is chosen once");
    // How many are done only counts behind the place that the read got.
    assert!(order.contains("@start=NULLIF(@P6,-1),@skip=@P9"));
    assert_eq!((sql.matches("@start=NULL,@skip=0;").count(), sql.matches("@start=NULL;").count()), (2, 0), "{sql}");
    assert!(rest.contains("WHERE number>@skip AND at>=@from"));
    assert_eq!(sql.matches("fn_xe_file_target_read_file(").count(), 5, "each read names one file");
    for read in sql.split("fn_xe_file_target_read_file(").skip(1) {
        assert!(read.starts_with("@path,NULL,"), "{read}");
    }
}
