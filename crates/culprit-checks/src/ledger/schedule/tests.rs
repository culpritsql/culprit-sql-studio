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
