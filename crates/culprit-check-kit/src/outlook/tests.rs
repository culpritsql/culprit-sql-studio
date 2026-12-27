use super::*;

/// Midnight of a Monday.
const NOW: i64 = 24 * 18_000 - 24 * 3;

fn file() -> CauseSubject {
    CauseSubject::Limit { limit: "file".into(), of: Some("data".into()) }
}

/// `used` gives the level so many hours before now.
fn course_of(goes: Goes, room: f64, hours: impl Iterator<Item = i64>, used: impl Fn(i64) -> f64) -> Course {
    let level = |before: i64| EarlierLevel {
        at: UtcHour(NOW - before),
        last: used(before),
        highest: used(before).max(used(before + 1)),
    };
    let levels = [(file(), hours.map(level).collect())].into();
    let reading = LimitReading { limit: file(), used: used(0), room, goes, warn_days: 30 };
    EarlierLevels::new(UtcHour(NOW), levels).course(&reading)
}

/// Contains the true day.
fn is_full_in(course: Course, days: f64) -> bool {
    matches!(course, Course::Full { soonest, latest, .. } if soonest - 0.01 <= days && days <= latest + 0.01)
}

#[test]
fn a_file_that_grows_every_day_has_a_date() {
    let grows = |before: i64| 60.0 - before as f64 * 2.0 / 24.0;
    assert!(is_full_in(course_of(Goes::Up, 100.0, 1..=240, grows), 20.0));
    // One reading a day is enough, and so are days on which nobody looked.
    assert!(is_full_in(course_of(Goes::Up, 100.0, (1..=10).map(|day| day * 24), grows), 20.0));
    assert!(is_full_in(course_of(Goes::Up, 100.0, (1..=240).filter(|hour| !(60..100).contains(hour)), grows), 20.0));
}

#[test]
fn a_weekend_without_growth_doesn_t_change_the_speed() {
    // Two for each working day, so ten in each week. NOW is the start of a Monday.
    let grown = |before: i64| {
        let of_day = |day: i64| if matches!(day % 7, 0 | 1) { 0.0 } else { 2.0 };
        (0..before / 24).map(of_day).sum::<f64>() + of_day(before / 24) * (before % 24) as f64 / 24.0
    };
    // 40 are left, on each day of the week.
    for day in 0..7 {
        let used = |before: i64| 60.0 + grown(day * 24) - grown(before + day * 24);
        assert!(is_full_in(course_of(Goes::Up, 100.0, 1..=336, used), 28.0), "{day} days before a Monday");
    }
}

#[test]
fn a_date_isn_t_given_further_ahead_than_somebody_can_know_or_has_to() {
    let grows = |per_day: f64| move |before: i64| 60.0 - before as f64 * per_day / 24.0;
    // Full in 20 days, but watched for only six and a half of them. A week is enough.
    assert_eq!(course_of(Goes::Up, 100.0, 1..=156, grows(2.0)), Course::Steady);
    assert!(is_full_in(course_of(Goes::Up, 100.0, 1..=168, grows(2.0)), 20.0));
    // 30 days are the warning time, 40 aren't in it.
    assert!(is_full_in(course_of(Goes::Up, 119.9, 1..=240, grows(2.0)), 29.95));
    assert_eq!(course_of(Goes::Up, 140.0, 1..=240, grows(2.0)), Course::Steady);
    // What is full tomorrow is known after a day.
    assert!(is_full_in(course_of(Goes::Up, 100.0, 1..=24, grows(40.0)), 1.0));
    assert_eq!(course_of(Goes::Up, 100.0, 1..=19, grows(40.0)), Course::TooShort);
}

#[test]
fn one_large_load_is_no_date() {
    let loaded = |before: i64| if before > 100 { 20.0 } else { 70.0 };
    assert!(matches!(course_of(Goes::Up, 100.0, 1..=240, loaded), Course::Uneven { .. }));
    // Nobody looked while it grew, so it can have been one step as well.
    let ends = (1..=20).chain(220..=240);
    assert_eq!(course_of(Goes::Up, 100.0, ends, |before| 60.0 - before as f64 / 12.0), Course::TooShort);
}

#[test]
fn what_doesn_t_grow_has_no_end() {
    assert_eq!(course_of(Goes::Up, 100.0, 1..=240, |_| 99.0), Course::Steady);
    assert_eq!(course_of(Goes::Up, 100.0, 1..=240, |before| 50.0 + before as f64 / 24.0), Course::Steady);
}

#[test]
fn a_log_that_is_emptied_every_day_counts_with_its_highest_value() {
    // It fills up to 80 in each day, and nobody would call that growth.
    let emptied = |before: i64| 80.0 - (before % 24) as f64 * 3.0;
    assert_eq!(course_of(Goes::UpAndDown, 100.0, 1..=240, emptied), Course::Steady);
    // Each day it gets two higher than the day before.
    let higher = |before: i64| emptied(before) - (before / 24) as f64 * 2.0;
    assert!(
        matches!(course_of(Goes::UpAndDown, 100.0, 1..=240, higher), Course::Full { per_day, .. } if per_day > 1.9)
    );
}

#[test]
fn an_unknown_limit_and_a_wrong_number_say_nothing() {
    let known = EarlierLevels::new(UtcHour(NOW), BTreeMap::new());
    let reading = LimitReading { limit: file(), used: 1.0, room: 10.0, goes: Goes::Up, warn_days: 30 };
    assert_eq!(known.course(&reading), Course::TooShort);
    assert_eq!(course_of(Goes::Up, 0.0, 1..=240, |_| 1.0), Course::TooShort);
    assert_eq!(course_of(Goes::Up, 100.0, 1..=240, |_| f64::NAN), Course::TooShort);
}

fn soon(soonest: f64, latest: f64, watched_days: f64) -> Option<SoonFull> {
    let reading = LimitReading { limit: file(), used: 60.0, room: 100.0, goes: Goes::Up, warn_days: 30 };
    SoonFull::new(Course::Full { soonest, latest, per_day: 1.5, watched_days }, &reading, UtcHour(NOW))
}

#[test]
fn the_days_are_rounded_so_that_the_true_one_is_between_them() {
    let days = |soonest, latest| soon(soonest, latest, 14.0).unwrap().days();
    assert_eq!(days(0.4, 0.9), "less than a day");
    assert_eq!(days(39.999, 40.001), "about 40 days");
    assert_eq!(days(3.2, 9.7), "3 to 10 days");
    let sentence = soon(3.2, 9.7, 13.9).unwrap().sentence();
    assert_eq!(sentence, "At the speed of the last 14 days, nothing is left in 3 to 10 days.");
}

#[test]
fn a_warning_says_between_which_times_it_is_full() {
    let warning = soon(2.0, 3.5, 14.0).unwrap();
    let at = |hours| UtcHour(NOW + hours).start().unwrap();
    let (from, until) = (at(48), at(84));
    let outlook = Outlook::ReachesLimit { from, until, per_day: 1.5, used: 60.0, room: 100.0, watched_days: 14.0 };
    assert_eq!(warning.outlook, outlook);
}

#[test]
fn only_what_is_full_soon_is_more_than_low() {
    let severity = |soonest| soon(soonest, 90.0, 14.0).unwrap().severity;
    assert_eq!((severity(10.0), severity(10.1)), (Severity::Medium, Severity::Low));
    let reading = LimitReading { limit: file(), used: 60.0, room: 100.0, goes: Goes::Up, warn_days: 30 };
    for course in [Course::Uneven { per_day: 9.0, watched_days: 14.0 }, Course::Steady, Course::TooShort] {
        assert_eq!(SoonFull::new(course, &reading, UtcHour(NOW)), None, "{course:?}");
    }
}

#[test]
fn a_scan_with_many_limits_keeps_the_fullest() {
    let reading = |used: f64| {
        let limit = CauseSubject::Limit { limit: "file".into(), of: Some(format!("{used}")) };
        LimitReading { limit, used, room: 100.0, goes: Goes::Up, warn_days: 30 }
    };
    let kept = fullest((0..=60).map(|used| reading(f64::from(used))).chain([reading(f64::NAN)]).collect());
    assert_eq!((kept.len(), kept[0].used, kept[39].used), (40, 60.0, 21.0));
}

#[test]
fn the_forecast_uses_only_complete_weeks_of_finite_past_observations() {
    let course = course_of(Goes::Up, 100.0, 1..=21 * 24, |before| 60.0 - before as f64 * 2.0 / 24.0);
    let Course::Full { watched_days, .. } = course else { panic!("{course:?}") };
    assert_eq!(watched_days, 14.0, "a 30-day warning needs the last two weeks");

    let level = |age, last, highest| EarlierLevel { at: UtcHour(NOW - age), last, highest };
    let observations = vec![
        level(0, 61.0, 62.0),
        level(-1, 62.0, 63.0),
        level(1, f64::NAN, 61.0),
        level(2, 60.0, f64::INFINITY),
        level(3, 59.0, 60.0),
    ];
    let levels = EarlierLevels::new(UtcHour(NOW), [(file(), observations)].into());
    let kept = &levels.levels[&file()];
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].at, UtcHour(NOW - 3));
}

#[test]
fn growth_must_continue_in_both_halves_and_not_accelerate_more_than_threefold() {
    let projection = |middle| course(&[(0.0, 10.0), (24.0, middle), (48.0, 14.0)], 2.0, 30.0);
    assert!(matches!(projection(11.0), Course::Full { .. }));
    assert!(matches!(projection(10.8), Course::Uneven { .. }));
    assert!(matches!(projection(10.0), Course::Uneven { .. }));
}
