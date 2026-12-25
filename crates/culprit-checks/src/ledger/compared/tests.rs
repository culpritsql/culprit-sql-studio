use super::{super::ranked::tests::*, *};
use culprit_model::{
    cause::CauseSubject,
    ledger::{Covered, LedgerMeasure},
    workload::share::{HourCompared, WorkMeasure},
};

const MINUTE: f64 = 60_000.0;
const WAIT: WorkMeasure = WorkMeasure::Wait { class: culprit_model::WaitClass::Lock };

/// The statement had all lock waits of the hour from 04:00 and none of the run time.
fn waited(minutes: f64) -> RankedStatements {
    let mut ranked = ranked(FROM, UNTIL, None);
    let waits = |work: &mut culprit_model::workload::family::RecordedWork, ms| {
        work.totals.waits.as_mut().unwrap().known_ms = [(culprit_model::WaitClass::Lock, ms)].into();
    };
    waits(&mut ranked.whole[0].work, minutes * MINUTE);
    waits(&mut ranked.statements[0].members[0].periods[0].work, minutes * MINUTE);
    ranked
}

/// The page of the same statement so many hours before, with one minute of waits.
fn before(hours: i64) -> HourPage {
    let page = page(&waited(1.0)).unwrap();
    HourPage { hour: page.hour.earlier(hours), ..page }
}

fn verdict(ranked: &RankedStatements, measure: WorkMeasure) -> Option<(HourCompared, u16, bool)> {
    let compared = ranked.compared.iter().find(|one| one.measure == measure)?;
    assert_eq!((&compared.statement, compared.earlier.hours), (&ranked.statements[0].id, 24));
    Some((compared.earlier.compared, compared.earlier.read, compared.is_incident))
}

fn compared(minutes: f64, saved: &[HourPage]) -> RankedStatements {
    let mut ranked = waited(minutes);
    let page = page(&ranked).unwrap();
    compare(&mut ranked, &page, saved);
    assert!(ranked.is_valid());
    ranked
}

#[test]
fn the_hours_before_say_whether_a_large_part_is_normal() {
    let three = [before(1), before(2), before(3)];
    assert_eq!(verdict(&compared(6.0, &three), WAIT), Some((HourCompared::Unusual, 3, true)));
    // Far more than before, but not enough time for an incident.
    assert_eq!(verdict(&compared(5.9, &three), WAIT), Some((HourCompared::Unusual, 3, false)));
    assert_eq!(verdict(&compared(1.9, &three), WAIT), Some((HourCompared::Usual, 3, false)));
    assert_eq!(verdict(&compared(6.0, &three[..2]), WAIT), Some((HourCompared::TooFewHours, 2, false)));
    assert_eq!(verdict(&compared(6.0, &[]), WAIT), Some((HourCompared::TooFewHours, 0, false)));
    assert_eq!(compared(6.0, &three).share(&waited(6.0).statements[0], WAIT).unwrap().earlier.unwrap().highest, MINUTE);
}

#[test]
fn only_a_large_part_is_compared() {
    let part = |own: f64| {
        let mut ranked = waited(6.0);
        ranked.whole[0].work.elapsed_ms = Some(500.0 / own);
        let page = page(&ranked).unwrap();
        compare(&mut ranked, &page, &[]);
        verdict(&ranked, WorkMeasure::Elapsed).is_some()
    };
    assert!(part(0.25) && !part(0.24));
}

#[test]
fn pages_of_another_history_or_source_say_nothing_about_it() {
    let other = |change: fn(&mut HourPage)| {
        let mut saved = [before(1), before(2), before(3)];
        change(&mut saved[0]);
        verdict(&compared(6.0, &saved), WAIT).unwrap()
    };
    assert_eq!(other(|page| page.scope.push_str("/secondary")), (HourCompared::TooFewHours, 2, false));
    assert_eq!(other(|page| page.source = "polls".into()), (HourCompared::TooFewHours, 2, false));
}

#[test]
fn a_part_of_an_hour_is_compared_once_the_rest_was_read() {
    let halves = |until: &str, from: &str| {
        let half = |from: &str, until: &str, minutes: f64| {
            let mut ranked = waited(minutes);
            let interval = |interval: &mut TelemetryInterval| {
                (interval.from, interval.until) = (from.into(), until.into());
            };
            ranked.whole.iter_mut().for_each(|period| interval(&mut period.interval));
            let members = ranked.statements[0].members.iter_mut();
            members.flat_map(|member| &mut member.periods).for_each(|period| interval(&mut period.interval));
            ranked
        };
        (half(FROM, until, 5.0), half(from, UNTIL, 1.0))
    };
    let (first, mut second) = halves("2030-05-06T04:30:00Z", "2030-05-06T04:30:00Z");
    let three = vec![before(1), before(2), before(3)];
    let mut early = first.clone();
    compare(&mut early, &page(&first).unwrap(), &three);
    assert_eq!(early.compared, []);
    let mut saved = three;
    saved.push(HourPage { input: culprit_model::Digest::sha256(b"first half"), ..page(&first).unwrap() });
    let late = page(&second).unwrap();
    compare(&mut second, &late, &saved);
    assert_eq!(verdict(&second, WAIT), Some((HourCompared::Unusual, 3, true)), "six minutes in the whole hour");
}

#[test]
fn an_interval_is_compared_with_the_day_before_it() {
    let interval = |from: &str| TelemetryInterval { native_id: "71".into(), from: from.into(), until: UNTIL.into() };
    let window = hours_to_compare(&interval("2030-05-06T04:30:00Z")).unwrap();
    let hour = page(&waited(1.0)).unwrap().hour;
    assert_eq!((window.before, window.hours), (UtcHour(hour.0 + 1), 25));
    assert_eq!(hours_to_compare(&interval("yesterday")), None);
}

#[test]
fn a_statement_that_none_of_the_hours_had_needs_all_of_them() {
    let without = |hours| {
        let mut page = before(hours);
        page.entries.retain(|key, _| matches!(key.subject, CauseSubject::Database));
        page
    };
    let day: Vec<_> = (1..=24).map(without).collect();
    assert_eq!(verdict(&compared(6.0, &day), WAIT), Some((HourCompared::Unusual, 24, true)));
    assert_eq!(verdict(&compared(6.0, &day[1..]), WAIT), Some((HourCompared::TooFewHours, 23, false)));
    let mut gap = day;
    gap[0].covered = Covered::part(0, 1_800).unwrap();
    assert_eq!(verdict(&compared(6.0, &gap), WAIT), Some((HourCompared::TooFewHours, 23, false)));
    assert!(gap[0].measured.contains(&LedgerMeasure::Work(WAIT)));
}
