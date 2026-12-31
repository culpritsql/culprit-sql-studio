use super::{super::ranked::tests::*, *};
use culprit_model::{
    cause::CauseSubject,
    ledger::{Covered, LedgerMeasure, OlderHours},
    workload::{
        family::WorkExtent,
        heavy::HeavyMeasure,
        share::{HourCompared, WorkMeasure},
    },
};

const MINUTE: f64 = 60_000.0;
const WAIT: WorkMeasure = WorkMeasure::Wait { class: culprit_model::WaitClass::Lock };
const LOCKS: HeavyMeasure = HeavyMeasure::Wait { class: culprit_model::WaitClass::Lock };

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
    EarlierPages { hours: hours.to_vec(), ..Default::default() }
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

/// Without a text, nobody knows whether a statement is the application's, unless the report lists it.
#[test]
fn the_one_that_waited_longest_has_a_name_if_it_has_a_text_or_is_listed() {
    let hour_of = |id: &StatementId, minutes| {
        let mut ranked = waited(minutes);
        let statement = &mut ranked.statements[0];
        if has_text(id) {
            assert_eq!(prove(statement), *id)
        } else {
            statement.id = id.clone()
        }
        ranked
    };
    let longest = |waited_before: &StatementId, listed: &StatementId| {
        let page = page(&hour_of(waited_before, 2.0)).unwrap();
        let saved = [HourPage { hour: page.hour.earlier(1), ..page }];
        let (_, ranked, _) = compared_part(hour_of(listed, 1.0), &saved);
        let day = ranked.contended.unwrap();
        assert_eq!((day.read, day.waits[0].waited_ms), (2, 3.0 * MINUTE));
        day.waits[0].longest.clone().map(|one| one.statement)
    };
    let with_text = prove(&mut waited(1.0).statements[0]);
    let [one, other] = ["0B", "0C"].map(|hash| StatementId::HashOnly { hash: hash.into(), schema: None });
    assert_eq!(longest(&with_text, &one), Some(with_text));
    assert_eq!(longest(&one, &one), Some(one.clone()));
    assert_eq!(longest(&one, &other), None);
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

/// Only this part of the hour.
fn in_part(from: &str, until: &str, mut ranked: RankedStatements) -> RankedStatements {
    let interval = |interval: &mut TelemetryInterval| (interval.from, interval.until) = (from.into(), until.into());
    ranked.whole.iter_mut().for_each(|period| interval(&mut period.interval));
    let members = ranked.statements.iter_mut().flat_map(|statement| &mut statement.members);
    members.flat_map(|member| &mut member.periods).for_each(|period| interval(&mut period.interval));
    ranked
}

/// What the comparison says about it, with the statements and the page as they are afterwards.
fn compared_part(mut ranked: RankedStatements, saved: &[HourPage]) -> (ComparedHour, RankedStatements, HourPage) {
    let mut page = page(&ranked).unwrap();
    let said = compare(&mut ranked, &mut page, &earlier(saved)).unwrap();
    assert!(ranked.is_valid() && page.is_valid());
    (said, ranked, HourPage { input: culprit_model::Digest::sha256(format!("{:?}", page.covered).as_bytes()), ..page })
}

const HALF: &str = "2030-05-06T04:30:00Z";

#[test]
fn a_part_of_an_hour_says_only_what_is_unusual_already() {
    let three = vec![before(1), before(2), before(3)];
    let so_far = |ranked: &RankedStatements| {
        let compared = ranked.compared.iter().find(|one| one.measure == WAIT)?;
        Some((compared.earlier.so_far, compared.is_incident))
    };
    let (_, usual, _) = compared_part(in_part(FROM, HALF, waited(1.9)), &three);
    assert_eq!(so_far(&usual), None, "the rest of the hour can still make it unusual");
    let (_, early, first) = compared_part(in_part(FROM, HALF, waited(5.0)), &three);
    assert_eq!(so_far(&early), Some((Some(5.0 * MINUTE), false)));
    let (_, whole, _) = compared_part(in_part(HALF, UNTIL, waited(1.0)), &[three, vec![first]].concat());
    assert_eq!(verdict(&whole, WAIT), Some((HourCompared::Unusual, 3, true)), "six minutes in the whole hour");
    assert_eq!(so_far(&whole), Some((None, true)));
}

/// A job that ran for some minutes. Later in the hour it's gone, and others wait much more.
#[test]
fn an_hour_that_goes_on_names_the_statement_and_later_says_what_it_had_in_the_end() {
    let three = vec![before(1), before(2), before(3)];
    let (said, _, first) = compared_part(in_part(FROM, HALF, waited(6.0)), &three);
    let [statement] = &said.heavy[..] else { panic!("one statement") };
    let part = statement.so_far.as_ref().unwrap();
    assert_eq!((part.from.as_str(), part.until.as_str(), part.seconds), (FROM, HALF, 1_800));
    assert_eq!((statement.work[0].own, statement.work[0].is_unusual, said.finished.len()), (360, true, 0));
    assert_eq!(first.large_so_far, [own_key(&statement.statement, WAIT)].into());

    let others = |from, until, minutes| {
        let mut ranked = in_part(from, until, waited(minutes));
        ranked.statements[0].id = StatementId::HashOnly { hash: "0B".into(), schema: None };
        ranked
    };
    const LATER: &str = "2030-05-06T04:50:00Z";
    let (said, _, second) = compared_part(others(HALF, LATER, 5.0), &[three.clone(), vec![first.clone()]].concat());
    assert!(said.finished.is_empty() && second.large_so_far.is_empty(), "the hour isn't over");
    let mut read = first;
    take(&mut read, second);
    let (said, _, last) = compared_part(others(LATER, UNTIL, 25.0), &[three, vec![read]].concat());
    let [finished] = &said.finished[..] else { panic!("{said:?}") };
    assert_eq!((&finished.statement, finished.work.len()), (&statement.statement, 1));
    let work = &finished.work[0];
    assert_eq!((work.measure, work.own, work.whole, work.extent), (LOCKS, 360, 2_160, WorkExtent::Exact));
    assert!(said.heavy.iter().all(|heavy| heavy.statement != statement.statement && heavy.so_far.is_none()));
    assert!(last.large_so_far.is_empty(), "the hour was read as a whole");
}

#[test]
fn an_hour_that_is_over_with_a_gap_is_no_running_one() {
    let three = vec![before(1), before(2), before(3)];
    let (_, _, first) = compared_part(in_part(FROM, "2030-05-06T04:10:00Z", waited(6.0)), &three);
    let (said, _, last) = compared_part(in_part(HALF, UNTIL, waited(6.0)), &[three, vec![first]].concat());
    let [statement] = &said.heavy[..] else { panic!("one statement") };
    assert_eq!((&statement.so_far, statement.work[0].extent), (&None, WorkExtent::AtLeast));
    assert_eq!(said.finished[0].work[0].extent, WorkExtent::AtLeast);
    // Nobody will read it as a whole, so its page has to keep the mark.
    assert_eq!(last.large_so_far, [own_key(&statement.statement, WAIT)].into());
}

#[test]
fn only_the_weeks_of_the_same_history_say_when_it_was_last_like_this() {
    let three = [before(1), before(2), before(3)];
    let older = |change: fn(&mut OlderHours)| {
        let page = before(7 * 24);
        let amounts = page.entries.keys().map(|key| (key.clone(), vec![(page.hour, 6.0 * MINUTE)])).collect();
        let statements = page.statements();
        let HourPage { scope, source, epoch, .. } = page;
        let (read, large_so_far, plans, days) = Default::default();
        let mut older = OlderHours { scope, source, epoch, amounts, read, large_so_far, statements, plans, days };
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
fn a_statement_that_none_of_the_hours_had_needs_twenty_of_them() {
    let without = |hours| {
        let mut page = before(hours);
        page.entries.retain(|key, _| matches!(key.subject, CauseSubject::Database));
        page
    };
    let day: Vec<_> = (1..=24).map(without).collect();
    assert_eq!(verdict(&compared(6.0, &day), WAIT), Some((HourCompared::Unusual, 24, true)));
    assert_eq!(verdict(&compared(6.0, &day[4..]), WAIT), Some((HourCompared::Unusual, 20, true)));
    assert_eq!(verdict(&compared(6.0, &day[5..]), WAIT), Some((HourCompared::TooFewHours, 19, false)));
    // The hour that is a day older has to be one of them, and a part of it isn't enough.
    assert_eq!(verdict(&compared(6.0, &day[..23]), WAIT), Some((HourCompared::TooFewHours, 23, false)));
    let mut gap = day;
    gap[23].covered = Covered::part(0, 1_800).unwrap();
    assert_eq!(verdict(&compared(6.0, &gap), WAIT), Some((HourCompared::TooFewHours, 23, false)));
    assert!(gap[23].measured.contains(&LedgerMeasure::Work(WAIT)));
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
        compare(&mut ranked, &mut page, &earlier(&three)).unwrap().heavy
    };
    let [statement] = &heavy(6.0)[..] else { panic!("one statement") };
    let queries: Vec<_> = statement.queries.iter().map(|query| query.query_id.as_str()).collect();
    assert_eq!((statement.hour.as_str(), queries), (FROM, vec!["1", "2"]));
    let work: Vec<_> = statement.work.iter().map(|work| (work.measure, work.own, work.is_unusual)).collect();
    assert_eq!(work, [(LOCKS, 360, true)]);
    assert!(heavy(5.9).is_empty());
}

#[test]
fn the_failures_of_a_statement_are_a_trouble_of_their_own() {
    let failing = |failed: f64, minutes: f64| {
        let mut ranked = waited(minutes);
        let runs = |period: &mut culprit_model::workload::family::RecordedPeriod, calls, failed| {
            (period.work.calls, period.work.failed_calls) = (calls, Some(failed));
        };
        runs(&mut ranked.whole[0], 1_000.0, failed);
        runs(&mut ranked.statements[0].members[0].periods[0], 100.0, failed);
        runs(&mut ranked.statements[0].members[1].periods[0], 100.0, 0.0);
        ranked
    };
    let usual = page(&failing(1.0, 1.0)).unwrap();
    let three = [1, 2, 3].map(|hours| HourPage { hour: usual.hour.earlier(hours), ..usual.clone() });
    let seen = |failed, minutes| {
        let mut ranked = failing(failed, minutes);
        let mut page = page(&ranked).unwrap();
        let heavy = compare(&mut ranked, &mut page, &earlier(&three)).unwrap().heavy;
        let said = |one: HeavyStatement| (one.work[0].measure, one.work[0].own, one.queries.len());
        heavy.into_iter().map(said).collect::<Vec<_>>()
    };
    // One of its two queries failed.
    let runs = (HeavyMeasure::FailedRuns, 5, 1);
    assert_eq!(seen(5.0, 1.0), [runs]);
    assert_eq!(seen(5.0, 6.0), [(LOCKS, 360, 2), runs]);
    assert_eq!(seen(4.0, 1.0), []);
}

#[test]
fn the_query_that_failed_most_often_comes_first() {
    let mut ranked = waited(1.0);
    let queries = |ranked: &RankedStatements| {
        failed_queries(&ranked.statements[0]).into_iter().map(|query| query.query_id).collect::<Vec<_>>()
    };
    assert!(queries(&ranked).is_empty(), "they failed in an earlier part of the hour");
    for (member, failed) in ranked.statements[0].members.iter_mut().zip([2.0, 7.0]) {
        member.periods[0].work.failed_calls = Some(failed);
    }
    assert_eq!(queries(&ranked), ["2", "1"]);
}
