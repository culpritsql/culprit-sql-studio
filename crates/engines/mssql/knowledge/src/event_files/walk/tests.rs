use super::*;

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
