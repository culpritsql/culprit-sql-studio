use super::*;
use culprit_model::{Digest, cause::CauseSubject};
use culprit_protocol::{IntervalRecording, QueryIdGeneration};

const NOON: i64 = 500_000 * 3_600;

fn limit(name: &str) -> CauseSubject {
    CauseSubject::Limit { limit: name.into(), of: None }
}

/// The seconds are counted from noon.
fn stamp(second: i64) -> String {
    culprit_model::format::iso_from_epoch((NOON + second) as f64)
}

fn at(second: i64) -> UtcInstant {
    UtcInstant::parse(&stamp(second)).unwrap()
}

fn read(until: i64) -> ReadInterval {
    let input = Digest::sha256(until.to_string().as_bytes());
    let (query_ids, recording) = (QueryIdGeneration::InTarget, IntervalRecording::Throughout);
    let (scope, source) = ("database-1".into(), "history".into());
    ReadInterval { scope, source, query_ids, recording, read_at: at(until), input }
}

type Samples = Vec<(UtcInstant, LimitsInUse)>;

/// One sample of the processor every 15 seconds.
fn cpu(from: i64, until: i64, percent: impl Fn(i64) -> f64) -> Samples {
    let ends = (from + 15..=until).step_by(15);
    ends.map(|end| {
        let used = vec![(limit("cpu"), percent(end))];
        (at(end), LimitsInUse { size: "cpu-limit=4".into(), seconds: Some(15), used })
    })
    .collect()
}

fn with_size(samples: Samples, size: &str) -> Samples {
    samples.into_iter().map(|(at, limits)| (at, LimitsInUse { size: size.into(), ..limits })).collect()
}

/// The captures one after the other, each with what those before it left. Says what the last one saw.
fn after(captures: Vec<(i64, Samples)>) -> (Vec<HourPage>, SeenLimits) {
    let mut saved = Vec::<HourPage>::new();
    let mut last = SeenLimits::default();
    for (until, samples) in captures {
        last = see_limits(&read(until), &at(until), samples, &saved).unwrap();
        for page in &last.pages {
            assert!(page.is_valid(), "{page:?}");
            match saved.iter_mut().find(|known| known.hour == page.hour) {
                Some(known) => {
                    take(known, page.clone());
                }
                None => saved.push(page.clone()),
            }
        }
    }
    (saved, last)
}

fn only(seen: &SeenLimits) -> &TimeAtLimit {
    let [time] = &seen.lately[..] else { panic!("one limit: {seen:?}") };
    time
}

#[test]
fn captures_of_ten_minutes_add_up_to_the_time_at_the_limit() {
    let busy = |end| if end <= 300 { 99.0 } else { 85.0 };
    let captures = (1..=6).map(|part| (part * 600, cpu((part - 1) * 600, part * 600, busy))).collect();
    let (saved, seen) = after(captures);
    let expected = TimeAtLimit {
        limit: limit("cpu"),
        span_seconds: 3_600.0,
        measured_seconds: 3_600.0,
        near_seconds: 3_600.0,
        reached_seconds: 300.0,
        highest_percent: 99.0,
    };
    assert_eq!(only(&seen), &expected);
    let [hour] = &saved[..] else { panic!("one hour") };
    assert!(hour.is_whole());
}

#[test]
fn the_shares_that_are_near_a_limit_and_reach_it_are_exact() {
    for (percent, near, reached) in [(79.9, 0.0, 0.0), (80.0, 15.0, 0.0), (94.9, 15.0, 0.0), (95.0, 15.0, 15.0)] {
        let (_, seen) = after(vec![(15, cpu(0, 15, |_| percent))]);
        let time = only(&seen);
        assert_eq!((time.near_seconds, time.reached_seconds, time.highest_percent), (near, reached, percent));
    }
}

#[test]
fn a_second_that_two_captures_read_counts_once() {
    let full = |_| 100.0;
    let first = (600, cpu(0, 600, full));
    let (saved, _) = after(vec![first.clone()]);
    let (again, seen) = after(vec![first.clone(), first.clone()]);
    assert_eq!(again, saved);
    assert!(seen.pages.is_empty(), "the same capture again leaves nothing new");
    assert_eq!(only(&seen).measured_seconds, 600.0, "and says the same as before");

    let (saved, seen) = after(vec![first, (900, cpu(300, 900, full))]);
    assert_eq!(only(&seen).measured_seconds, 900.0);
    assert!(!saved[0].skipped);
}

#[test]
fn a_missing_part_stays_unmeasured_and_lengthens_the_span() {
    let (_, seen) = after(vec![(600, cpu(0, 600, |_| 50.0)), (1_800, cpu(1_200, 1_800, |_| 50.0))]);
    let time = only(&seen);
    assert_eq!((time.measured_seconds, time.span_seconds), (1_200.0, 1_800.0));
}

#[test]
fn samples_that_come_a_second_late_leave_no_hole_and_an_absent_one_does() {
    let mut samples = cpu(0, 60, |_| 50.0);
    samples[1].0 = at(31);
    let (_, seen) = after(vec![(60, samples.clone())]);
    assert_eq!(only(&seen).measured_seconds, 60.0);
    samples.remove(1);
    let (_, seen) = after(vec![(60, samples)]);
    assert_eq!(only(&seen).measured_seconds, 45.0);
}

#[test]
fn a_sample_without_a_length_lasts_since_the_one_before_it() {
    let unknown = |samples: Samples| -> Samples {
        samples.into_iter().map(|(at, limits)| (at, LimitsInUse { seconds: None, ..limits })).collect()
    };
    let (_, seen) = after(vec![(600, unknown(cpu(0, 600, |_| 50.0)))]);
    assert_eq!(only(&seen).measured_seconds, 585.0, "nobody knows how long the first one is");
    let (_, seen) = after(vec![(600, unknown(cpu(0, 600, |_| 50.0))), (1_200, unknown(cpu(600, 1_200, |_| 50.0)))]);
    assert_eq!(only(&seen).measured_seconds, 1_185.0, "the next capture goes on where the last one ended");
    let mut apart = unknown(cpu(0, 30, |_| 50.0));
    apart[1].0 = at(76);
    let (_, seen) = after(vec![(90, apart)]);
    assert!(seen.lately.is_empty(), "more than a minute apart");
}

#[test]
fn a_new_size_starts_over() {
    let full = |_| 100.0;
    let larger = |samples| with_size(samples, "cpu-limit=8");
    let mut changed = cpu(600, 900, full);
    changed.extend(larger(cpu(900, 1_200, |_| 40.0)));
    let (_, seen) = after(vec![(600, cpu(0, 600, full)), (1_200, changed)]);
    let time = only(&seen);
    assert_eq!((time.measured_seconds, time.reached_seconds), (300.0, 0.0));
}

#[test]
fn a_capture_over_the_end_of_an_hour_writes_both_and_older_hours_are_left_out() {
    let (saved, seen) = after(vec![(3_900, cpu(3_300, 3_900, |_| 100.0))]);
    let hours: Vec<_> = saved.iter().map(|page| (page.hour.0, page.covered.parts().to_vec())).collect();
    assert_eq!(hours, [(500_000, vec![(3_300, 3_600)]), (500_001, vec![(0, 300)])]);
    assert_eq!(only(&seen).reached_seconds, 600.0);

    let (_, seen) = after(vec![(600, cpu(0, 600, |_| 100.0)), (9_000, cpu(8_400, 9_000, |_| 50.0))]);
    assert_eq!(only(&seen).reached_seconds, 0.0, "that was more than two hours before");
}

#[test]
fn each_limit_counts_only_the_samples_that_measured_it() {
    let mut samples = cpu(0, 60, |_| 50.0);
    samples[3].1.used.push((limit("workers"), 97.0));
    let (_, seen) = after(vec![(60, samples)]);
    let measured: Vec<_> = seen.lately.iter().map(|time| (&time.limit, time.measured_seconds)).collect();
    assert_eq!(measured, [(&limit("cpu"), 60.0), (&limit("workers"), 15.0)]);
}

#[test]
fn a_history_needs_its_own_hours_and_the_one_before_the_last() {
    let needed = |from, until| {
        let hours = hours_for_limits(&stamp(from), &stamp(until)).unwrap();
        (hours.before.0 - 500_000, hours.hours)
    };
    assert_eq!(needed(600, 1_200), (1, 2));
    assert_eq!(needed(3_300, 3_900), (2, 2));
    assert_eq!(needed(3_000, 3_600), (1, 2), "nothing of the next hour is in it");
    assert_eq!(needed(1_800, 9_000), (3, 3), "a history of two hours");
}

/// Another database has limits of its own, and its time at them would make this one look full.
#[test]
fn what_was_measured_of_another_database_or_by_another_source_adds_nothing() {
    let (saved, _) = after(vec![(600, cpu(0, 600, |_| 100.0))]);
    let others: [fn(&mut HourPage); 2] = [|page| page.scope.push('x'), |page| page.source.push('x')];
    for change in others {
        let mut saved = saved.clone();
        saved.iter_mut().for_each(change);
        let seen = see_limits(&read(1_200), &at(1_200), cpu(600, 1_200, |_| 50.0), &saved).unwrap();
        assert_eq!((only(&seen).measured_seconds, only(&seen).reached_seconds), (600.0, 0.0));
    }
}

/// A capture that comes late can lie around what others have read. Whatever two of them have would count twice.
#[test]
fn of_a_late_part_only_the_seconds_that_nobody_read_are_new() {
    let read = Covered::part(300, 600).unwrap();
    for (from, until, new) in [
        (0, 900, Some((0, 300))),
        (0, 300, Some((0, 300))),
        (0, 200, Some((0, 200))),
        (300, 600, None),
        (400, 900, Some((600, 900))),
        (700, 900, Some((700, 900))),
    ] {
        assert_eq!(not_in(Some(&read), from, until), new, "{from} to {until}");
    }
}
