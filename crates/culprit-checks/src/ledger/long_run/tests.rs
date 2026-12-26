use super::{
    super::{HoursBefore, tests::*},
    *,
};
use culprit_model::ledger::{Covered, HourPage, LedgerKey};

const MINUTE: f64 = 60_000.0;

fn longest(hour: i64, id: StatementId, minutes: f64) -> HourPage {
    let key = LedgerKey { subject: CauseSubject::Statement { id }, by: None, measure: LedgerMeasure::LongestRun };
    let page = page(1, Covered::whole(), &[(key, super::super::tests::highest(minutes * MINUTE))]);
    HourPage { measured: [LedgerMeasure::LongestRun].into(), ..at(hour, page) }
}

fn usual(pages: Vec<HourPage>) -> Option<UsualRun> {
    usual_run(&[open(pages, HoursBefore { before: UtcHour(200), hours: 200 })], &statement("0A"))
}

fn statement(hash: &str) -> RunKey {
    RunKey::Statement { hash: hash.into() }
}

fn minutes(run: Option<UsualRun>) -> Option<f64> {
    Some(run?.longest_ms.get() as f64 / MINUTE)
}

/// One hour after the other, with the longest run of each. The result is in minutes.
fn after(minutes: &[f64]) -> Option<(f64, f64)> {
    let pages = minutes.iter().zip(100..).map(|(&minutes, hour)| longest(hour, with_text("UPDATE totals"), minutes));
    usual(pages.collect()).map(|run| (run.longest_ms.get() as f64 / MINUTE, f64::from(run.limit_ms) / MINUTE))
}

#[test]
fn a_run_is_long_from_twice_the_longest_one_and_from_a_minute() {
    assert_eq!(after(&[2.0, 3.0, 2.5]), Some((3.0, 6.0)));
    assert_eq!(after(&[0.1, 0.5, 0.2]), Some((0.5, 1.0)));
    assert_eq!(after(&[0.1, 0.6, 0.2]), Some((0.6, 1.2)));
}

#[test]
fn fewer_than_three_hours_only_raise_the_limit_of_an_unknown_run() {
    assert_eq!(after(&[]), None);
    assert_eq!(after(&[0.1, 0.1]), Some((0.1, 5.0)));
    assert_eq!(after(&[40.0]), Some((40.0, 80.0)));
}

/// A job each night.
#[test]
fn one_run_far_above_the_others_is_normal_only_if_another_one_was_like_it() {
    assert_eq!(after(&[1.0, 1.0, 1.0, 30.0]), Some((1.0, 2.0)));
    assert_eq!(after(&[1.0, 1.0, 1.0, 30.0, 1.0, 29.0]), Some((29.0, 58.0)));
    // It isn't far above if it took less than twice as long.
    assert_eq!(after(&[1.0, 1.0, 1.0, 1.9]), Some((1.9, 3.8)));
}

#[test]
fn every_statement_with_the_hash_counts_and_no_other_one() {
    let other = StatementId::HashOnly { hash: "0B".into(), schema: None };
    let pages =
        |id: StatementId| vec![longest(100, id, 9.0), longest(101, hash_only(), 1.0), longest(102, hash_only(), 1.0)];
    assert_eq!(minutes(usual(pages(with_text("SELECT 1")))), Some(9.0));
    assert_eq!(minutes(usual(pages(other))), Some(1.0));
}

#[test]
fn an_hour_from_before_the_history_started_over_says_nothing() {
    let before = HourPage { epoch: "before".into(), ..longest(100, hash_only(), 9.0) };
    assert_eq!(minutes(usual(vec![before, longest(101, hash_only(), 1.0)])), Some(1.0));
}

#[test]
fn the_longest_of_the_statistics_and_the_polls_counts_and_only_the_polls_say_at_least() {
    let window = HoursBefore { before: UtcHour(200), hours: 200 };
    let of_polls = |minutes| HourPage { source: "polls".into(), ..longest(100, hash_only(), minutes) };
    let both = |statistics, polls| {
        let ledgers = [vec![longest(100, with_text("SELECT 1"), statistics)], vec![of_polls(polls)]]
            .map(|pages| open(pages, window));
        let run = usual_run(&ledgers, &statement("0A")).unwrap();
        (run.longest_ms.get() as f64 / MINUTE, run.extent)
    };
    assert_eq!(both(9.0, 8.0), (9.0, WorkExtent::Exact));
    assert_eq!(both(9.0, 9.5), (9.5, WorkExtent::AtLeast));
}
