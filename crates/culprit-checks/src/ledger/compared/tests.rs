use super::{super::ranked::tests::*, *};
use culprit_model::{
    cause::CauseSubject,
    ledger::{Covered, LedgerMeasure, OlderHours},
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

fn earlier(hours: &[HourPage]) -> EarlierPages {
    EarlierPages { hours: hours.to_vec(), older: vec![] }
}

fn compared(minutes: f64, saved: &[HourPage]) -> RankedStatements {
    compared_with(minutes, &earlier(saved))
}

fn compared_with(minutes: f64, saved: &EarlierPages) -> RankedStatements {
    let mut ranked = waited(minutes);
    let mut page = page(&ranked).unwrap();
    compare(&mut ranked, &mut page, saved).unwrap();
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
        let mut page = page(&ranked).unwrap();
        compare(&mut ranked, &mut page, &earlier(&[])).unwrap();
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
    compare(&mut early, &mut page(&first).unwrap(), &earlier(&three)).unwrap();
    assert_eq!(early.compared, []);
    let mut saved = three;
    saved.push(HourPage { input: culprit_model::Digest::sha256(b"first half"), ..page(&first).unwrap() });
    let mut late = page(&second).unwrap();
    compare(&mut second, &mut late, &earlier(&saved)).unwrap();
    assert_eq!(verdict(&second, WAIT), Some((HourCompared::Unusual, 3, true)), "six minutes in the whole hour");
}

#[test]
fn only_the_weeks_of_the_same_history_say_when_it_was_last_like_this() {
    let three = [before(1), before(2), before(3)];
    let older = |change: fn(&mut OlderHours)| {
        let page = before(7 * 24);
        let amounts = page.entries.keys().map(|key| (key.clone(), vec![(page.hour, 6.0 * MINUTE)])).collect();
        let statements = page.statements();
        let HourPage { scope, source, epoch, .. } = page;
        let mut older = OlderHours { scope, source, epoch, amounts, read: Default::default(), statements };
        change(&mut older);
        let saved = EarlierPages { older: vec![older], ..earlier(&three) };
        verdict(&compared_with(6.0, &saved), WAIT)
    };
    assert_eq!(older(|_| ()), Some((HourCompared::Scheduled, 3, false)));
    let unusual = Some((HourCompared::Unusual, 3, true));
    assert_eq!(older(|older| older.scope.push_str("/secondary")), unusual);
    assert_eq!(older(|older| older.source = "polls".into()), unusual);
    assert_eq!(older(|older| older.epoch = "zero".into()), unusual);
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

/// Its two queries ran 100 times each in every hour.
fn equal() -> RankedStatements {
    let mut ranked = waited(1.0);
    prove(&mut ranked.statements[0]);
    ranked.whole[0].work.calls = 200.0;
    ranked.statements[0].members.iter_mut().for_each(|member| member.periods[0].work.calls = 100.0);
    ranked
}

fn hours_with_equal_calls(ranked: &RankedStatements, change: impl FnOnce(&mut Vec<HourPage>)) -> Option<u16> {
    let whole = page(&equal()).unwrap();
    let mut saved: Vec<_> =
        (1..=3).map(|hours| HourPage { hour: whole.hour.earlier(hours), ..whole.clone() }).collect();
    change(&mut saved);
    let mut ranked = ranked.clone();
    let mut page = page(&ranked).unwrap();
    compare(&mut ranked, &mut page, &earlier(&saved)).unwrap();
    assert!(ranked.is_valid());
    ranked.call_patterns.first().map(|pattern| pattern.hours)
}

#[test]
fn equal_calls_are_found_in_the_hours_whose_runs_were_all_counted() {
    let after = |change: fn(&mut Vec<HourPage>)| hours_with_equal_calls(&equal(), change);
    assert_eq!(after(|_| ()), Some(4));
    assert_eq!(after(|saved| saved.truncate(1)), None, "two hours are too few");
    assert_eq!(
        after(|saved| saved[0].covered = Covered::part(0, 1_800).unwrap()),
        Some(3),
        "half an hour says nothing"
    );
    assert_eq!(after(|saved| saved[0].matching_calls.clear()), None, "that hour had other counts");
    assert_eq!(after(|saved| saved[0].text_rules = None), Some(3), "its statement can have another ID now");
}

/// The source numbers its queries anew after somebody emptied its history. The first compile tells them apart.
#[test]
fn queries_that_have_the_numbers_of_former_ones_have_no_calls_from_them() {
    let of_former_queries = |hour: &mut HourPage| {
        let mut former = equal();
        for member in &mut former.statements[0].members {
            member.query.qualifiers.insert("first_compiled".into(), "before".into());
        }
        hour.matching_calls = page(&former).unwrap().matching_calls;
    };
    let emptied = |hours_ago: usize| {
        hours_with_equal_calls(&equal(), |saved| saved[hours_ago - 1..].iter_mut().for_each(of_former_queries))
    };
    assert_eq!([emptied(1), emptied(2), emptied(3)], [None, None, Some(3)], "only the hours since then count");
}

#[test]
fn an_hour_that_is_not_over_has_no_pattern_yet() {
    let mut ranked = equal();
    let until = "2030-05-06T04:30:00Z";
    ranked.whole[0].interval.until = until.into();
    ranked.statements[0].members.iter_mut().for_each(|member| member.periods[0].interval.until = until.into());
    assert_eq!(hours_with_equal_calls(&ranked, |_| ()), None);
}

#[test]
fn a_statement_with_a_large_part_of_the_hour_is_named_with_its_queries() {
    let three = [before(1), before(2), before(3)];
    let heavy = |minutes| {
        let mut ranked = waited(minutes);
        let mut page = page(&ranked).unwrap();
        compare(&mut ranked, &mut page, &earlier(&three)).unwrap()
    };
    let [statement] = &heavy(6.0)[..] else { panic!("one statement") };
    let queries: Vec<_> = statement.queries.iter().map(|query| query.query_id.as_str()).collect();
    assert_eq!((statement.hour.as_str(), queries), (FROM, vec!["1", "2"]));
    let work: Vec<_> = statement.work.iter().map(|work| (work.measure, work.own_seconds, work.is_unusual)).collect();
    assert_eq!(work, [(WAIT, 360, true)]);
    assert!(heavy(5.9).is_empty());
}
