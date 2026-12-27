use super::*;
use crate::ledger::{Taken, day, take};
use culprit_check_kit::outlook::Course;
use culprit_model::{Digest, UtcInstant, outlook::Goes};
use culprit_protocol::{IntervalRecording, QueryIdGeneration};

fn read(at: &str) -> ReadInterval {
    ReadInterval {
        scope: "database".into(),
        source: "spaces".into(),
        query_ids: QueryIdGeneration::InTarget,
        recording: IntervalRecording::Throughout,
        read_at: UtcInstant::parse(at).unwrap(),
        input: Digest::json(&at).unwrap(),
    }
}

fn data_file(used: f64) -> LimitReading {
    let limit = CauseSubject::Limit { limit: "file".into(), of: Some("data".into()) };
    LimitReading { limit, used, room: 100.0, goes: Goes::Up, warn_days: 30 }
}

fn page(at: &str, used: f64) -> HourPage {
    page_of_levels(read(at), &[data_file(used)]).unwrap().unwrap()
}

/// A file that starts with 40 on the first and gets two larger every day, read once a day.
fn fortnight() -> Vec<HourPage> {
    (1..=14).map(|day| page(&format!("2026-03-{day:02}T10:20:30Z"), 38.0 + f64::from(day) * 2.0)).collect()
}

fn course(saved: &EarlierPages) -> Course {
    levels_before(&read("2026-03-15T10:20:30Z"), saved).course(&data_file(68.0))
}

fn ends_in(course: Course, days: f64) -> bool {
    matches!(course, Course::Full { soonest, latest, .. } if soonest - 0.1 < days && days < latest + 0.1)
}

#[test]
fn saved_readings_say_when_a_file_is_full() {
    let saved = EarlierPages { hours: fortnight(), ..Default::default() };
    assert!(ends_in(course(&saved), 16.0), "{:?}", course(&saved));
}

#[test]
fn a_day_without_its_hours_still_counts() {
    let mut hours = fortnight();
    let days = hours.drain(..5).filter_map(|page| day([page])).collect();
    let saved = EarlierPages { hours, days, ..Default::default() };
    let Course::Full { soonest, latest, watched_days, .. } = course(&saved) else { panic!("it grows every day") };
    assert!(soonest < 16.5 && 15.5 < latest, "{soonest} to {latest}");
    assert!(watched_days > 13.0, "{watched_days}");
}

#[test]
fn several_readings_of_an_hour_keep_the_last_and_the_highest() {
    let mut first = page("2026-03-01T10:00:00Z", 70.0);
    assert_eq!(take(&mut first, page("2026-03-01T10:30:00Z", 20.0)), Taken::Added);
    let value = *first.entries.values().next().unwrap();
    assert!(matches!(value, LedgerValue::Level { first: 70.0, last: 20.0, highest: 70.0, .. }), "{value:?}");
}

#[test]
fn another_database_another_source_or_another_meaning_doesn_t_count() {
    let changes: [fn(&mut HourPage); 3] =
        [|page| page.scope.push('x'), |page| page.source.push('x'), |page| page.epoch.push('x')];
    for change in changes {
        let mut hours = fortnight();
        hours.iter_mut().for_each(change);
        assert_eq!(course(&EarlierPages { hours, ..Default::default() }), Course::TooShort);
    }
}

#[test]
fn what_another_source_missed_of_the_same_hours_changes_nothing() {
    let missed = |page: HourPage| HourPage {
        source: "other".into(),
        covered: Covered::part(0, 600).unwrap(),
        skipped: true,
        ..page
    };
    let both = fortnight().into_iter().chain(fortnight().into_iter().map(missed)).collect();
    let alone = course(&EarlierPages { hours: fortnight(), ..Default::default() });
    assert_eq!(course(&EarlierPages { hours: both, ..Default::default() }), alone);
}

#[test]
fn a_scan_without_limits_leaves_no_page() {
    assert!(page_of_levels(read("2026-03-15T10:20:30Z"), &[]).unwrap().is_none());
}
