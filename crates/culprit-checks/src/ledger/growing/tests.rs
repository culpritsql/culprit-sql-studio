use super::{super::tests::*, *};
use crate::ledger::HoursBefore;
use culprit_model::ledger::{Covered, HourPage, LedgerMeasure, OlderDay};
use std::collections::BTreeSet;

const MINUTE: f64 = 60_000.0;
const NOW: UtcHour = UtcHour(20_000 * 24 + 12);

fn own() -> StatementId {
    StatementId::HashOnly { hash: "0A".into(), schema: None }
}

/// How many minutes the statement and everything else ran.
type Minutes = (f64, f64);

/// Each hour by how many hours ago it was, and each day by how many weeks. `None` if nobody read it.
fn ledger(of_hour: impl Fn(i64) -> Option<Minutes>, of_day: impl Fn(i64) -> Option<Minutes>) -> Ledger {
    let elapsed = LedgerMeasure::Work(WorkMeasure::Elapsed);
    let calls = LedgerMeasure::Work(WorkMeasure::Calls);
    let mut older = OlderAmounts::default();
    let mut pages = Vec::new();
    for ago in 0..=11 * 24 {
        let (hour, Some((minutes, rest))) = (NOW.earlier(ago), of_hour(ago)) else { continue };
        let entries = [
            (own_key(&own(), WorkMeasure::Elapsed), minutes * MINUTE),
            (database_key(WorkMeasure::Elapsed), (minutes + rest) * MINUTE),
            (LedgerKey::calls_of(own()), minutes * 10.0),
            (database_key(WorkMeasure::Calls), (minutes + rest) * 10.0),
        ];
        if ago <= 24 {
            let entries: Vec<_> = entries.into_iter().map(|(key, amount)| (key, sum(amount))).collect();
            let page = at(hour.0, page(1, Covered::whole(), &entries));
            pages.push(HourPage { measured: [elapsed, calls].into(), ..page });
        } else {
            for measure in [elapsed, calls] {
                older.read.entry(measure).or_insert_with(BTreeSet::new).insert(hour);
            }
            for (key, amount) in entries.into_iter().filter(|(_, amount)| *amount > 0.0) {
                older.amounts.entry(key).or_default().push((hour, amount));
            }
        }
    }
    for ago in 12..=35 {
        let Some((minutes, rest)) = of_day((ago + 3) / 7) else { continue };
        let own = [(CauseSubject::Statement { id: own() }, minutes * MINUTE)].into_iter().filter(|(_, had)| *had > 0.0);
        let all = (CauseSubject::Database, (minutes + rest) * MINUTE);
        let day = OlderDay { elapsed_ms: own.chain([all]).collect(), left_out_ms: 0.0 };
        older.days.insert(NOW.earlier(ago * 24).in_day().0, day);
    }
    Ledger::of(pages, HoursBefore { before: NOW.earlier(-1), hours: 25 }).with_older(older)
}

/// Whose work has grown, or `None` if nobody can say.
fn grown(ledger: &Ledger) -> Option<Vec<GrowingWork>> {
    let found = growing(ledger, [(&own(), &own())].into_iter())?;
    assert!(found.iter().all(GrowingWork::is_valid), "{found:?}");
    Some(found)
}

/// The statement ran for so many minutes in each hour of these days, and for one minute in each hour before.
fn after(days: i64, minutes: f64) -> usize {
    let hour = |ago| Some(if ago < days * 24 { (minutes, 9.0) } else { (1.0, 9.0) });
    let found = grown(&ledger(hour, |_| Some((24.0, 216.0)))).unwrap();
    assert!(found.iter().all(|work| work.statement.is_some()), "{found:?}");
    found.len()
}

#[test]
fn a_statement_that_takes_longer_on_three_days_than_a_week_before_is_named_with_both_times() {
    let twice = |ago| Some(if ago < 72 { (2.0, 9.0) } else { (1.0, 9.0) });
    let found = grown(&ledger(twice, |_| Some((24.0, 216.0)))).unwrap();
    let [work] = found.as_slice() else { panic!("{found:?}") };
    assert_eq!((work.statement.as_ref(), work.days.len()), (Some(&own()), 3));
    assert_eq!((work.elapsed_ms(), work.week_before_ms()), (144.0 * MINUTE, 72.0 * MINUTE));
    assert_eq!(work.calls, Some(CallsCompared { now: 1_440.0, week_before: 720.0 }));
    assert_eq!((work.days[0].read, Some(work.days[0].until.clone())), (24, NOW.earlier(-1).start()));
    assert_eq!((after(2, 2.0), after(3, 2.0)), (0, 1), "two days say nothing yet");
}

#[test]
fn it_takes_half_as_much_again_and_ten_minutes_more_a_day() {
    // 24 minutes a day before.
    assert_eq!((after(3, 1.49), after(3, 1.5)), (0, 1));
    let from_half_a_minute = |now: f64| {
        let hour = |ago| Some(if ago < 72 { (now, 9.0) } else { (0.5, 9.0) });
        grown(&ledger(hour, |_| Some((12.0, 216.0)))).unwrap().len()
    };
    assert_eq!((from_half_a_minute(0.9), from_half_a_minute(0.92)), (0, 1), "9.6 and 10.08 minutes more");
}

#[test]
fn the_highest_of_the_weeks_before_counts() {
    let twice = |ago| Some(if ago < 72 { (2.0, 9.0) } else { (1.0, 9.0) });
    let of_weeks = |second: f64, third: f64| {
        let day = |weeks| match weeks {
            2 => Some((second, 216.0)),
            3 => Some((third, 216.0)),
            _ => None,
        };
        grown(&ledger(twice, day)).unwrap().len()
    };
    assert_eq!((of_weeks(24.0, 24.0), of_weeks(40.0, 24.0), of_weeks(24.0, 40.0)), (1, 0, 0));
}

#[test]
fn more_load_on_everything_is_not_the_fault_of_one_statement() {
    let twice = |ago| Some(if ago < 72 { (2.0, 18.0) } else { (1.0, 9.0) });
    let found = grown(&ledger(twice, |_| Some((24.0, 216.0)))).unwrap();
    let [work] = found.as_slice() else { panic!("{found:?}") };
    assert_eq!(
        (work.statement.as_ref(), work.elapsed_ms(), work.week_before_ms()),
        (None, 1_440.0 * MINUTE, 720.0 * MINUTE)
    );
    assert_eq!(work.calls, Some(CallsCompared { now: 14_400.0, week_before: 7_200.0 }));
    // The week before was a holiday, and the one before that wasn't.
    assert_eq!(grown(&ledger(twice, |_| Some((48.0, 432.0)))), Some(vec![]));
}

#[test]
fn a_new_statement_has_not_grown() {
    let new = |ago| Some(if ago < 72 { (3.0, 9.0) } else { (0.0, 9.0) });
    assert_eq!(grown(&ledger(new, |_| Some((0.0, 216.0)))), Some(vec![]));
}

#[test]
fn nobody_can_say_it_while_too_few_hours_or_weeks_are_known() {
    let day = |_| Some((24.0, 216.0));
    let without = |missing: i64| {
        let hour = move |ago: i64| (ago % 24 >= missing).then_some(if ago < 72 { (2.0, 9.0) } else { (1.0, 9.0) });
        grown(&ledger(hour, day)).map(|found| found.len())
    };
    assert_eq!((without(4), without(5)), (Some(1), None));
    let twice = |ago| Some(if ago < 72 { (2.0, 9.0) } else { (1.0, 9.0) });
    assert_eq!(grown(&ledger(twice, |_| None)), None, "the week before can have been a holiday");
    assert!(grown(&ledger(twice, |weeks| if weeks == 3 { day(weeks) } else { None })).is_some());
    let ten_days = |ago| twice(ago).filter(|_| ago < 9 * 24);
    assert_eq!(grown(&ledger(ten_days, day)), None);
}
