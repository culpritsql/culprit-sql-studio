use super::*;
use crate::event_files::{
    fixture::{event_row, file_row},
    played::FileServer,
};
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;

const NAME: &str = "error_reported";

/// For a list of names SQL Server decodes every event of every file, and it does the same for a time that it compares
/// outside of the function. 50 MB of them already took longer than the second that a statement has.
#[test]
fn the_function_itself_leaves_out_other_names_and_other_times() {
    for in_window in [false, true] {
        let sql = events_sql(NAME, in_window);
        let (_, condition) = sql.split_once("sys.fn_xe_file_target_read_file(").unwrap();
        let (condition, _) = condition.split_once(") named").unwrap();
        assert!(condition.contains("WHERE object_name=N'error_reported'"), "{sql}");
        assert_eq!(condition.contains("timestamp_utc>=@from AND timestamp_utc<@until"), in_window, "{sql}");
        assert!(!sql.contains(" IN ("), "{sql}");
        assert_eq!(sql.matches("fn_xe_file_target_read_file").count(), 1, "one statement asks for one name: {sql}");
    }
}

/// A server without free memory still has to say what fails. Nothing is written to tempdb either.
#[test]
fn the_next_events_are_found_without_query_memory() {
    for in_window in [false, true] {
        let sql = events_sql(NAME, in_window);
        assert_eq!(sql.matches("ORDER BY").count(), sql.matches("ORDER BY (SELECT NULL)").count(), "{sql}");
        assert!(!sql.contains("TABLE") && !sql.contains("INSERT") && !sql.contains("GROUP BY"), "{sql}");
        assert!(sql.contains("SELECT TOP (@P1)") && sql.ends_with("OPTION(MAXDOP 1)"), "{sql}");
    }
}

/// Half a character at the end of one text costs the whole answer: the driver refuses it.
#[test]
fn the_beginning_of_an_event_never_ends_within_a_character() {
    let sql = events_sql(NAME, false);
    assert_eq!(sql.matches("LEFT(event_data").count(), 1);
    assert!(sql.contains("LEFT(event_data COLLATE Latin1_General_100_CI_AS_SC,"), "{sql}");
}

#[test]
fn the_name_of_a_file_says_when_it_began() {
    let of = |path: &str| EventFile::of(path.to_owned(), None).began.map(|at| at.to_rfc3339());
    assert_eq!(of("/log/system_health_0_132223320000000000.xel").as_deref(), Some("2020-01-01T06:00:00+00:00"));
    for unknown in ["/log/system_health.xel", "/log/system_health_*.xel", "/log/system_health_0_.xel", ""] {
        assert_eq!(of(unknown), None, "{unknown}");
    }
    assert!(EventFile::of("/log/system_health_*.xel".into(), None).is_pattern());
}

fn time(at: &str) -> DateTime<Utc> {
    parse_utc_instant(at).unwrap()
}

/// These are the values that SQL Server 2017, 2019 and 2022 themselves had as the border of an event. They were found by
/// trying, and to a millisecond.
#[test]
fn an_event_and_the_value_that_finds_it_have_the_same_bits() {
    for (event, border) in [
        ("2026-12-30T13:23:12.251Z", "0335-10-02T11:33:46.410"),
        ("2026-12-30T13:23:35.985Z", "0335-10-02T11:34:10.144"),
        ("2026-12-30T13:24:02.060Z", "0335-10-02T11:34:36.219"),
    ] {
        let value = format!("{:?}", Compares::Bits.parameter(time(event)).unwrap());
        assert!(value.contains(border), "{event}: {value}");
        let value = format!("{:?}", Compares::Right.parameter(time(event)).unwrap());
        assert!(value.contains(event.trim_end_matches('Z')), "{value}");
    }
}

/// In each block of 30.5 hours the last 6.5 have no value. The border then moves to a time that has one, and never so that
/// an event would be missing. The first and the last millisecond of a block are only partly in it.
#[test]
fn a_time_without_a_value_moves_to_the_next_one_that_has_a_value() {
    let [block, last, next] =
        ["2026-12-30T01:49:25.841Z", "2026-12-31T01:49:25.840Z", "2026-12-31T08:21:57.004Z"].map(time);
    let borders = |at| [true, false].map(|earlier| Compares::Bits.border(at, earlier));
    for at in [block, block + SHOWN, last - SHOWN, last, next, next + SHOWN] {
        assert_eq!(borders(at), [at, at]);
    }
    for at in [last + SHOWN, last + TimeDelta::hours(3), next - SHOWN] {
        assert_eq!(borders(at), [last, next]);
        assert_eq!([true, false].map(|earlier| Compares::Right.border(at, earlier)), [at, at]);
    }
    let within = block + TimeDelta::nanoseconds(300);
    for compares in [Compares::Bits, Compares::Right] {
        assert_eq!([true, false].map(|earlier| compares.border(within, earlier)), [block, block + SHOWN]);
    }
    let value = |at| format!("{:?}", Compares::Bits.parameter(at).unwrap());
    assert!(value(block).contains("0335-10-02T00:00:00.0005136"), "{}", value(block));
    assert!(value(last).contains("0335-10-02T23:59:59.9995136"), "{}", value(last));
    assert!(value(next).contains("0335-10-03T00:00:00.0007360"), "{}", value(next));
    let mut at = block;
    while at < next + TimeDelta::days(40) {
        let [before, after] = borders(at);
        assert!(before <= at && at <= after && after - before <= next - last, "{at}");
        assert_eq!((borders(before), borders(after)), ([before; 2], [after; 2]));
        at += TimeDelta::nanoseconds(2_220_123_456_700);
    }
}

const NOON: &str = "2026-10-11T12:00:00Z";

fn file() -> EventFile {
    EventFile::of("/log/system_health_0_134362080000000000.xel".into(), None)
}

/// The one that SQL Server began an hour later.
fn next_file() -> EventFile {
    EventFile::of("/log/system_health_0_134362116000000000.xel".into(), None)
}

fn ago(minutes: i64) -> DateTime<Utc> {
    time(NOON) - TimeDelta::minutes(minutes)
}

/// Events so many milliseconds after noon, each in a block of its own.
fn events_after(times: &[i64]) -> Vec<Event> {
    let path = file().path;
    let event = |(ms, nth): (&i64, i64)| Event {
        path: path.clone(),
        file: path.clone(),
        offset: nth * 4_096,
        at: time(NOON) + TimeDelta::milliseconds(*ms),
        xml: String::new(),
        is_cut: false,
    };
    times.iter().zip(1..).map(event).collect()
}

/// A network can be gone after quiet minutes, and then hundreds of sessions fail at once. What failed before that says
/// nothing about how many more there are.
#[test]
fn a_flood_after_quiet_minutes_counts_as_a_flood() {
    // One in a minute, and then one in 10 ms.
    let events = events_after(&[0, 60_000, 120_000, 120_010, 120_020, 120_030]);
    let second = TimeDelta::seconds(1);
    let rest = Rate::of(&events, events[5].at + second).rest();
    assert!((100.0..=150.0).contains(&rest), "{rest} more in the next second");
    let mut stretch = Stretch::of(&file());
    stretch.go_behind(&events);
    assert_eq!(stretch.events_in(second), Some(100.0));
}

/// One event says nothing about how fast others follow it, and behind the end of the time nobody expects another one.
#[test]
fn a_pace_needs_two_events_and_some_time_behind_them() {
    let rest = |times: &[i64], ends| Rate::of(&events_after(times), time(NOON) + TimeDelta::milliseconds(ends)).rest();
    assert_eq!(rest(&[0], 1_000), 0.0);
    assert_eq!(rest(&[0, 10], 1_010), 200.0);
    for ends in [10, 0] {
        assert_eq!(rest(&[0, 10], ends), 0.0, "the time ended after {ends} ms");
    }
}

/// The events of the last minute then have times that are still to come. Whoever gives up a part of them has to say so.
#[test]
fn what_nobody_reads_can_be_later_than_a_clock_that_somebody_set_back() {
    let files = Files { all: vec![file()], written_after: TimeDelta::minutes(2) };
    let mut walker = Walker::new(NAME, Walk::default(), &files, time(NOON));
    walker.walk.older.push(Stretch::of(&files.all[0]));
    walker.leave_out_before(time(NOON) + TimeDelta::minutes(10));
    let missing = walker.incomplete_before().unwrap();
    assert!(missing >= time(NOON) + TimeDelta::seconds(50), "{missing}");
}

/// The names of these files don't say when SQL Server began them, so only the clock says when the older one ended.
#[test]
fn a_file_that_ended_can_have_an_event_of_the_millisecond_of_the_read() {
    let all = ["/log/first.xel", "/log/second.xel"].map(|path| EventFile::of(path.into(), None)).to_vec();
    let files = Files { all, written_after: TimeDelta::minutes(2) };
    let mut walker = Walker::new(NAME, Walk::default(), &files, time(NOON));
    walker.walk.older.push(Stretch::of(&files.all[0]));
    let walk = walker.stop(Compares::Right);
    let next = Walker::new(NAME, walk, &files, time(NOON) + TimeDelta::minutes(5));
    assert_eq!(next.waits_before(), Some(time(NOON) + SHOWN));
}

/// Most servers have hours without a failure, and each look back costs a question. Behind a time that had some events, the
/// next one is only as long as a step can probably read.
#[test]
fn a_quiet_time_makes_the_next_one_eight_times_as_long() {
    let (mut server, mut learned) = (FileServer::new(NOON), Learned::default());
    let limits = Limits::new(MOST_STEPS, 1_000, 1 << 20, 3 << 20).with_largest(1_000);
    let steps = Steps::new(&mut server, limits, &mut learned);
    let files = Files { all: vec![file()], written_after: TimeDelta::minutes(2) };
    // Nobody knows yet how long an event takes, so a step should find three.
    for (done, longer) in [(0, 8), (1, 3), (2, 1), (100, 1)] {
        let mut walker = Walker::new(NAME, Walk::default(), &files, time(NOON));
        let [from, until] = [20, 10].map(|minutes| Some(time(NOON) - TimeDelta::minutes(minutes)));
        walker.read_all_of(Stretch { from, until, done, ..Stretch::of(&files.all[0]) }, false, &steps);
        assert_eq!(walker.walk.window, Some(TimeDelta::minutes(10 * longer)), "after {done} events");
        assert_eq!(walker.walk.is_quiet, done == 0);
    }
}

/// Whoever looks behind a block goes on from there, so what isn't new must not count as something behind it. And only the
/// server knows that no block begins at a place: a read that was stopped, or that isn't allowed, says nothing about it.
#[tokio::test]
async fn only_a_newer_event_of_a_later_block_is_behind_a_block() {
    const BLOCK: i64 = 4_096;
    let event = |offset, at: &str| Ok(vec![event_row(1, offset, at, "<event/>")]);
    let refused = |code| Err(ReadError::Source(Error::new(code, "the server refused it")));
    for (answer, expected) in [
        (event(2 * BLOCK, NOON), Ok(Some(2 * BLOCK))),
        (event(BLOCK, NOON), Ok(None)),
        (event(2 * BLOCK, "2026-10-11T11:00:00Z"), Ok(None)),
        (Ok(Vec::new()), Ok(None)),
        (refused(ErrorCode::QueryFailed), Ok(None)),
        (refused(ErrorCode::PermissionDenied), Err(ErrorCode::PermissionDenied)),
        (Err(ReadError::Stopped(CollectionStop::ByteLimit)), Err(ErrorCode::QueryFailed)),
    ] {
        let (mut server, mut learned) = (FakeRead::new(vec![answer]), Learned::default());
        let mut steps = Steps::new(&mut server, Limits::new(MOST_STEPS, 1_000, 1 << 20, 3 << 20), &mut learned);
        let since = time(NOON) - TimeDelta::minutes(2);
        let first = steps.first_behind(NAME, &Stretch::of(&file()), BLOCK, since).await;
        assert_eq!(first.map(|first| first.map(|event| event.offset)).map_err(|error| error.code), expected);
    }
}

/// The place says which of two parts is newer, but only if one of them ends before the other one begins.
#[test]
fn a_part_that_overlaps_a_later_one_is_not_newer() {
    let part = |blocks: Range<i64>, minutes, which| Waiting {
        file: 0,
        blocks,
        end: time(NOON) + TimeDelta::minutes(minutes),
        which,
    };
    let newest = |of: Range<i64>| Waiting::newest(vec![part(0..100, 5, 0), part(of, 0, 1)]).unwrap().which;
    for (blocks, expected) in [(100..200, 1), (150..200, 1), (50..200, 0), (99..200, 0), (0..100, 0)] {
        assert_eq!(newest(blocks.clone()), expected, "{blocks:?}");
    }
    let empty = Waiting::newest(vec![part(100..100, 5, 0), part(100..100, 0, 1)]);
    assert_eq!(empty.unwrap().which, 0, "at the same place the later one is newer");
}

/// The names share the time of the read. Whoever only waits for older events gets none of it now.
#[test]
fn only_names_that_wait_for_events_as_new_as_these_share_the_time() {
    let files = Files { all: vec![file()], written_after: TimeDelta::minutes(2) };
    let walkers = [10, 5, 10, 10].map(|minutes| {
        let mut walker = Walker::new(NAME, Walk::default(), &files, time(NOON));
        walker.is_at_the_end = true;
        let until = Some(time(NOON) - TimeDelta::hours(1) + TimeDelta::minutes(minutes));
        walker.walk.older.push(Stretch { until, ..Stretch::of(&files.all[0]) });
        walker
    });
    let next = next(&walkers, 0).unwrap();
    assert_eq!((next.name, next.is_newest, next.names), (3, false, 3));
}

/// A read that never came to the newest events of a name knows nothing about them, so the next one asks for all of them.
/// If a part is known, the next one first asks for those from now on.
#[test]
fn a_part_of_the_newest_events_only_waits_if_something_is_known_about_them() {
    let files = Files { all: vec![file()], written_after: TimeDelta::minutes(2) };
    let nothing = Stretch::of(&files.all[0]);
    let earlier = Some(time(NOON) - TimeDelta::minutes(10));
    for (newest, is_known) in [
        (nothing.clone(), false),
        (Stretch { behind: Some(4_096), ..nothing.clone() }, true),
        (Stretch { from: earlier, ..nothing.clone() }, true),
        (Stretch { done: 3, last: Some(4_096), latest: earlier, ..nothing.clone() }, true),
    ] {
        let mut walker = Walker::new(NAME, Walk::default(), &files, time(NOON));
        (walker.has_begun, walker.walk.newest) = (true, Some(newest.clone()));
        let walk = walker.stop(Compares::Right);
        let from = if is_known { Some(time(NOON)) } else { None };
        assert_eq!((walk.newest.unwrap().from, walk.older.len()), (from, usize::from(is_known)), "{newest:?}");
    }
}

/// The first step of each name asks what is behind the block that the last read was in. A later one, or one for older events,
/// goes on in its own block. Otherwise each step would pay for a second question.
#[tokio::test]
async fn only_the_first_step_for_the_newest_events_looks_behind_its_block() {
    let is_there = EventFile { bytes: Some(1 << 20), ..file() };
    let files = Files { all: vec![is_there], written_after: TimeDelta::minutes(2) };
    // Now no value has the bits of an event's time.
    let now = time("2026-12-31T03:00:00Z");
    let latest = Some(now - TimeDelta::minutes(1));
    let part = Stretch { done: 3, last: Some(8_192), latest, reached: latest, ..Stretch::of(&files.all[0]) };
    for (is_newest, has_begun, looks_behind) in [(true, false, true), (true, true, false), (false, false, false)] {
        let mut walker = Walker::new(NAME, Walk::default(), &files, now);
        walker.has_begun = has_begun;
        walker.put_back(part.clone(), is_newest);
        let mut server = FakeRead::new(vec![Ok(Vec::new()), Ok(Vec::new())]);
        let mut learned = Learned { compares: Compares::Bits, ..Learned::default() };
        let limits = Limits::new(MOST_STEPS, 1_000, 1 << 20, 3 << 20);
        let next = Next { name: 0, is_newest, names: 1 };
        walker.step(&mut Steps::new(&mut server, limits, &mut learned), 1, next).await.unwrap();
        let [most, _, behind, done, ..] = &server.calls[0].parameters[..] else { panic!("{}", server.calls[0].sql) };
        let (is_one, place) = (*most == SqlParameter::Integer(1), if looks_behind { 8_192 } else { -1 });
        assert_eq!((is_one, behind), (looks_behind, &SqlParameter::Integer(place)), "{is_newest} {has_begun}");
        assert_eq!(done, &SqlParameter::Integer(if looks_behind { 0 } else { 3 }));
    }
}

/// The function returns everything again that was read of a block. If this read has no time for that, or if nobody knows yet
/// how fast the server is now, a quarter of the time has fewer events. That costs no question.
#[tokio::test]
async fn a_block_with_too_many_events_goes_on_with_a_quarter_of_its_time() {
    let files = Files { all: vec![file()], written_after: TimeDelta::minutes(2) };
    let latest = Some(time(NOON) - TimeDelta::minutes(1));
    let part = Stretch { done: 100, last: Some(8_192), latest, reached: latest, ..Stretch::of(&files.all[0]) };
    let [fast, slow] = [(10, 1), (60, 12)]
        .map(|(opening, event)| Pace { opening: Duration::from_millis(opening), event: Duration::from_millis(event) });
    for (pace, is_measured, takes_a_quarter) in [(fast, false, true), (slow, true, true), (fast, true, false)] {
        let mut walker = Walker::new(NAME, Walk::default(), &files, time(NOON));
        walker.walk.newest = Some(part.clone());
        let mut server = FakeRead::new(vec![Ok(Vec::new())]);
        let mut learned = Learned { compares: Compares::Right, pace: Some(pace), ..Learned::default() };
        let mut steps = Steps::new(&mut server, Limits::new(MOST_STEPS, 5, 1 << 20, 3 << 20), &mut learned);
        steps.is_measured = is_measured;
        walker.step(&mut steps, 1, Next { name: 0, is_newest: true, names: 1 }).await.unwrap();
        assert_eq!(walker.walk.older.len(), usize::from(takes_a_quarter), "{pace:?} {is_measured}");
        assert_eq!(server.calls.is_empty(), takes_a_quarter, "{pace:?} {is_measured}");
    }
}

/// Without a list of the files, no place says where an event comes that SQL Server writes late. So the next read asks for the
/// last minutes again, but only then.
#[test]
fn only_the_last_minutes_of_unlisted_files_are_read_again() {
    let [listed, pattern] = ["/log/system_health_0_134362080000000000.xel", "/log/system_health_*.xel"]
        .map(|path| Files { all: vec![EventFile::of(path.into(), None)], written_after: TimeDelta::minutes(2) });
    let ago = |minutes| Some(time(NOON) - TimeDelta::minutes(minutes));
    for (files, until, from) in [(&listed, 0, 0), (&pattern, 10, 0), (&pattern, 2, 0), (&pattern, 0, 2)] {
        let mut walker = Walker::new(NAME, Walk::default(), files, time(NOON));
        let all = Stretch::of(&files.all[0]);
        walker.walk.newest = Some(Stretch { from: ago(0), ..all.clone() });
        walker.expects_late_ones(&Stretch { from: ago(20), until: ago(until), ..all }, Compares::Right);
        assert_eq!(walker.walk.newest.unwrap().from, ago(from), "{} until {until}", files.all[0].path);
    }
}

/// A file rarely ends with a full block, so its last whole block isn't at the distance of the others. This tries both places
/// before it goes half as far. A place that the server refused says where to begin the next time, if a block could be there.
#[tokio::test]
async fn the_last_block_is_looked_for_from_the_end_of_the_file_and_in_the_distance_of_the_others() {
    let files = Files { all: vec![file()], written_after: TimeDelta::minutes(2) };
    let refused = || Err(ReadError::Source(Error::new(ErrorCode::QueryFailed, "no block begins there")));
    let found = |offset| Ok(vec![event_row(1, offset, NOON, "<event/>")]);
    for (refused_before, answers, expected) in [
        (None, vec![refused(), refused(), found(550)], [983, 980, 540].as_slice()),
        (Some(980), vec![refused(), found(540)], &[970, 530]),
    ] {
        let (mut server, mut learned) = (FakeRead::new(answers), Learned::default());
        let mut steps = Steps::new(&mut server, Limits::new(MOST_STEPS, 1_000, 1 << 20, 3 << 20), &mut learned);
        let mut walker = Walker::new(NAME, Walk::default(), &files, time(NOON));
        let (stretch, mut nearest) = (Stretch::of(&files.all[0]), refused_before);
        let ahead = walker.far_ahead(&stretch, &mut steps, (100, 10, 1_003), &mut nearest, time(NOON)).await.unwrap();
        assert_eq!(ahead.map(|(place, event)| (place, event.offset)), expected.last().map(|last| (*last, last + 10)));
        assert_eq!(nearest, Some(if refused_before.is_none() { 980 } else { 970 }));
        let asked: Vec<_> = server.calls.iter().map(|call| call.parameters[2].clone()).collect();
        assert_eq!(asked, expected.iter().map(|place| SqlParameter::Integer(*place)).collect::<Vec<_>>());
    }
}

/// Whoever has to read a block from its beginning gets fewer of its events with a shorter time. If nothing was in front of the
/// next event, that one alone takes too long. It's tried again, but not forever.
#[tokio::test]
async fn a_step_that_took_too_long_is_only_a_failed_try_if_nothing_was_in_front_of_it() {
    let files = Files { all: vec![file()], written_after: TimeDelta::minutes(2) };
    let latest = Some(time(NOON) - TimeDelta::minutes(1));
    let begins = Stretch::of(&files.all[0]);
    let goes_on = Stretch { done: 3, last: Some(8_192), latest, reached: latest, ..begins.clone() };
    for (part, failed) in [(goes_on, [0, 0].as_slice()), (begins.clone(), &[1]), (Stretch { failed: 2, ..begins }, &[])]
    {
        let mut server = FakeRead::new(Vec::new());
        let mut learned = Learned { compares: Compares::Right, ..Learned::default() };
        let mut steps = Steps::new(&mut server, Limits::new(MOST_STEPS, 1_000, 1 << 20, 3 << 20), &mut learned);
        let mut walker = Walker::new(NAME, Walk::default(), &files, time(NOON));
        assert!(walker.cannot_go_on(part.clone(), false, &mut steps).await.unwrap().is_none());
        assert_eq!(walker.walk.older.iter().map(|part| part.failed).collect::<Vec<_>>(), failed, "{part:?}");
        assert_eq!(walker.walk.left_out_before.is_some(), failed.is_empty(), "nobody gets it any more");
    }
}

/// After somebody set the clock back, the names of the files aren't in the order of time any more.
#[tokio::test]
async fn after_the_clock_was_set_back_only_the_file_that_was_written_last_counts() {
    let (earlier, later) = (file().path, next_file().path);
    let both = [earlier.as_str(), later.as_str()];
    for (seconds, expected) in [(-3_600, &both[..]), (300, &both[..]), (301, &both[..1])] {
        let written_later = replace(&file_row(&earlier), &[("written_later", Val::Int(seconds))]);
        let mut server = FakeRead::new(vec![Ok(vec![file_row(&later), written_later])]);
        let files = files(&mut server, &Log::usual("/log/system_health_*.xel")).await.unwrap();
        assert_eq!(files.all.iter().map(EventFile::path).collect::<Vec<_>>(), expected, "{seconds}");
    }
}

/// Whoever goes on has counted the events since the beginning of its time. With another beginning, the count would be of
/// other events.
#[test]
fn only_a_part_that_begins_can_leave_out_older_events() {
    for (done, until, expected) in [
        (0, None, Some(ago(10))),
        (0, Some(ago(5)), Some(ago(10))),
        (0, Some(ago(10)), None),
        (0, Some(ago(20)), None),
        (3, None, None),
        (3, Some(ago(5)), None),
    ] {
        let mut stretch = Stretch { done, until, ..Stretch::of(&file()) };
        stretch.only_since(ago(10));
        assert_eq!(stretch.from, expected, "{done} until {until:?}");
    }
}

/// The driver refuses an answer for which the read has no room left, and then nobody gets anything of it.
#[test]
fn a_read_ends_before_an_answer_has_no_room() {
    for (bytes, is_over) in [(0, false), (2 << 20, false), ((2 << 20) + 1, true)] {
        let (mut server, mut learned) = (FileServer::new(NOON), Learned::default());
        let limits = Limits::new(MOST_STEPS, 1_000, 1 << 20, 3 << 20);
        let steps = Steps { bytes, ..Steps::new(&mut server, limits, &mut learned) };
        assert_eq!(steps.is_over(), is_over, "{bytes}");
    }
}

/// Without a time where it begins, a part begins with its file. If a step probably has the time for all of it, a second one
/// for the first minutes would only cost another question.
#[test]
fn a_part_that_fits_into_a_step_is_not_split() {
    let files = Files { all: vec![file(), next_file()], written_after: TimeDelta::minutes(2) };
    let until = files.all[0].began.unwrap() + TimeDelta::minutes(10);
    for (window, from) in [(15, None), (5, Some(until - TimeDelta::minutes(5)))] {
        let (mut server, mut learned) = (FileServer::new(NOON), Learned::default());
        learned.compares = Compares::Right;
        let steps = Steps::new(&mut server, Limits::new(MOST_STEPS, 1_000, 1 << 20, 3 << 20), &mut learned);
        let mut walker = Walker::new(NAME, Walk::default(), &files, time(NOON));
        walker.walk.older.push(Stretch { until: Some(until), ..Stretch::of(&files.all[0]) });
        walker.walk.window = Some(TimeDelta::minutes(window));
        assert_eq!(walker.older(&steps).unwrap().from, from, "{window} minutes");
        assert_eq!(walker.walk.older.len(), usize::from(from.is_some()));
    }
}

/// SQL Server can still write an event of the last two minutes, and that comes into a block behind those of this list.
#[test]
fn whoever_waits_for_the_last_minutes_also_waits_for_what_comes_late() {
    let listed = EventFile { bytes: Some(8_192), ..file() };
    let files = Files { all: vec![listed], written_after: TimeDelta::minutes(2) };
    for (until, late) in [(10, 0), (2, 0), (1, 1)] {
        let (mut server, mut learned) = (FileServer::new(NOON), Learned::default());
        let steps = Steps::new(&mut server, Limits::new(MOST_STEPS, 1_000, 1 << 20, 3 << 20), &mut learned);
        let mut walker = Walker::new(NAME, Walk::default(), &files, time(NOON));
        walker.walk.older.push(Stretch { until: Some(ago(until)), ..Stretch::of(&files.all[0]) });
        assert_eq!(walker.older(&steps).unwrap().blocks, 0..8_192);
        let waits: Vec<_> = walker.walk.older.iter().map(|part| part.blocks.clone()).collect();
        assert_eq!(waits, vec![8_192..i64::MAX; late], "until {until} minutes ago");
    }
}

/// Nobody gets the rest of a block whose next event always takes too long. That must not hide the blocks behind it. Only a
/// list of the files says where those are.
#[tokio::test]
async fn an_event_that_takes_too_long_only_hides_the_rest_of_its_block() {
    let [listed, pattern] = [file().path.as_str(), "/log/system_health_*.xel"]
        .map(|path| Files { all: vec![EventFile::of(path.into(), None)], written_after: TimeDelta::minutes(2) });
    for (files, end, behind) in [
        (&listed, i64::MAX, Some(8_193..i64::MAX)),
        (&listed, 8_194, Some(8_193..8_194)),
        (&listed, 8_193, None),
        (&pattern, i64::MAX, None),
    ] {
        // Nobody knows how this server compares a time, so no shorter one has fewer events.
        let (mut server, mut learned) = (FakeRead::new(Vec::new()), Learned::default());
        let mut steps = Steps::new(&mut server, Limits::new(MOST_STEPS, 1_000, 1 << 20, 3 << 20), &mut learned);
        let mut walker = Walker::new(NAME, Walk::default(), files, time(NOON));
        let all = Stretch::of(&files.all[0]);
        let part = Stretch { done: 3, last: Some(8_192), failed: 2, blocks: 0..end, latest: Some(ago(1)), ..all };
        assert!(walker.cannot_go_on(part, false, &mut steps).await.unwrap().is_none());
        let waits = walker.walk.older.pop().map(|part| (part.behind, part.done, part.blocks));
        assert_eq!(waits, behind.map(|blocks| (Some(8_192), 0, blocks)), "{} until {end}", files.all[0].path);
        assert!(walker.walk.left_out_before.is_some(), "the read says that something is missing");
    }
}
