use super::*;
use culprit_model::UtcInstant;

fn at(time: &str) -> UtcHour {
    UtcHour::containing(&UtcInstant::parse(time).unwrap())
}

fn is_same(earlier: &str, now: &str) -> bool {
    is_same_schedule(at(earlier), at(now))
}

#[test]
fn a_job_of_one_to_four_weeks_comes_at_the_same_time() {
    let now = at("2030-05-29T23:00:00Z");
    let days = |days: i64| is_same_schedule(now.earlier(days * 24), now);
    let planned: Vec<_> = (0..=35).filter(|&one| days(one)).collect();
    assert_eq!(planned, [7, 14, 21, 28, 30], "30 days before is the 29th of the month before");
}

#[test]
fn a_clock_change_or_a_late_start_is_still_the_same_time() {
    let now = at("2030-05-15T23:00:00Z");
    let off = |hours: i64| is_same_schedule(UtcHour(now.earlier(7 * 24).0 + hours), now);
    assert!((-2..=2).all(off), "also when that is already the next day");
    assert!(!off(-3) && !off(3));
}

#[test]
fn the_same_day_of_the_month_before_is_the_same_schedule() {
    assert!(is_same("2030-04-10T03:00:00Z", "2030-05-10T04:00:00Z"));
    assert!(!is_same("2030-04-11T03:00:00Z", "2030-05-10T03:00:00Z"));
    assert!(is_same("2030-12-10T03:00:00Z", "2031-01-10T03:00:00Z"));
    // April has no 31st, and the 30th of May isn't its last day.
    assert!(!is_same("2030-05-01T03:00:00Z", "2030-05-31T03:00:00Z"));
    assert!(is_same("2030-04-30T03:00:00Z", "2030-05-30T03:00:00Z"));
}

#[test]
fn the_last_day_of_a_month_is_the_same_as_the_last_day_of_the_month_before() {
    for (earlier, now) in [
        ("2030-05-31T22:00:00Z", "2030-06-30T22:00:00Z"),
        ("2030-04-30T22:00:00Z", "2030-05-31T22:00:00Z"),
        ("2030-02-28T01:00:00Z", "2030-03-31T01:00:00Z"),
        ("2028-01-31T01:00:00Z", "2028-02-29T01:00:00Z"),
        // It started late, when the next month had begun.
        ("2030-06-01T00:00:00Z", "2030-06-30T23:00:00Z"),
        // For a server that is 14 hours ahead, this is the first hour of the last day.
        ("2030-05-30T10:00:00Z", "2030-06-29T10:00:00Z"),
    ] {
        assert!(is_same(earlier, now), "{earlier} and {now}");
    }
    assert!(!is_same("2030-05-30T09:00:00Z", "2030-06-29T06:00:00Z"));
}

/// The start of the run of the day before and its length.
fn day_before(like_it: &[i64], now: i64) -> Option<(i64, i64)> {
    let like_it = like_it.iter().copied().map(UtcHour).collect();
    let run = started_the_day_before(&like_it, run_since(&like_it, UtcHour(now)))?;
    Some((run.start.0, run.end.0 - run.start.0))
}

#[test]
fn a_daily_run_started_at_the_same_time_on_both_days_before() {
    assert_eq!(day_before(&[952, 976], 1000), Some((976, 1)));
    assert_eq!(day_before(&[976], 1000), None, "once isn't a pattern");
    assert_eq!(day_before(&[952], 1000), None, "it didn't run yesterday");
    // Two hours off on each day are the same time, and three aren't.
    assert_eq!(day_before(&[950, 978], 1000), Some((978, 1)));
    assert_eq!(day_before(&[949, 976], 1000), None);
    assert_eq!(day_before(&[952, 973], 1000), None);
}

#[test]
fn only_the_start_of_a_run_counts() {
    // It has run since 1000, and it ran for five hours on both days before.
    let days: Vec<_> = (952..957).chain(976..981).chain(1000..1004).collect();
    assert_eq!(day_before(&days, 1004), Some((976, 5)));
    // It started an hour later every day, and yesterday's run was longer.
    let days: Vec<_> = (951..953).chain(975..990).collect();
    assert_eq!(day_before(&days, 1000), Some((975, 15)));
    // It never stopped since the day before yesterday, so nothing started at this time.
    let days: Vec<_> = (940..1000).collect();
    assert_eq!(day_before(&days, 1000), None);
}
