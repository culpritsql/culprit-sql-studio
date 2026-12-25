use super::{super::ranked::tests::*, *};
use crate::ledger::compare;
use culprit_model::{
    WaitClass,
    ledger::{EarlierPages, HourPage},
    workload::{family::RecordedWork, share::RankedStatements},
};

const LOCKS: WorkMeasure = WorkMeasure::Wait { class: WaitClass::Lock };

/// Of seven hours: the runs of a statement, and of its time and its lock waits the own and the whole amount.
const HOURS_READ: [(f64, [f64; 2], [f64; 2]); 7] = [
    (18_782.0, [710_236.0, 1_246_205.0], [4_849.0, 4_955.0]),
    (15_088.0, [493_746.0, 881_254.0], [6_693.0, 6_823.0]),
    (13_024.0, [664_062.0, 1_031_863.0], [3_230.0, 3_400.0]),
    (8_784.0, [369_220.0, 601_023.0], [3_605.0, 3_621.0]),
    (6_374.0, [124_977.0, 334_106.0], [7_958.0, 8_588.0]),
    (9_464.0, [143_952.0, 337_289.0], [5_865.0, 5_896.0]),
    (12_668.0, [230_476.0, 538_327.0], [6_318.0, 6_367.0]),
];

fn hour_with(calls: f64, elapsed: [f64; 2], locks: [f64; 2]) -> RankedStatements {
    let mut ranked = ranked(FROM, UNTIL, None);
    let set = |work: &mut RecordedWork, calls, elapsed, locks| {
        (work.calls, work.elapsed_ms) = (calls, Some(elapsed));
        work.totals.waits.as_mut().unwrap().known_ms = [(WaitClass::Lock, locks)].into();
    };
    ranked.statements[0].members.truncate(1);
    set(&mut ranked.statements[0].members[0].periods[0].work, calls, elapsed[0], locks[0]);
    set(&mut ranked.whole[0].work, calls, elapsed[1], locks[1]);
    ranked
}

/// The hour from 04:00 after those before it, the last one first.
fn after(now: RankedStatements, before: impl IntoIterator<Item = (i64, RankedStatements)>) -> RankedStatements {
    let mut ranked = now;
    let mut now = page(&ranked).unwrap();
    let pages = before.into_iter().map(|(hours, ranked)| {
        let page = page(&ranked).unwrap();
        HourPage { hour: page.hour.earlier(hours), ..page }
    });
    let saved = EarlierPages { hours: pages.collect(), older: vec![], days: vec![] };
    compare(&mut ranked, &mut now, &saved).unwrap();
    assert!(ranked.is_valid());
    ranked
}

fn over_day(ranked: &RankedStatements, measure: WorkMeasure) -> Option<&RecordedShare> {
    ranked.share_over_day(&ranked.statements[0], measure)
}

#[test]
fn seven_hours_have_one_share_that_no_single_hour_has() {
    let mut read = HOURS_READ.iter().rev().map(|&(calls, elapsed, locks)| hour_with(calls, elapsed, locks));
    let now = read.next().unwrap();
    let ranked = after(now, (1..).zip(read));
    let time = over_day(&ranked, WorkMeasure::Elapsed).unwrap();
    assert_eq!((time.own, time.whole, time.calls), (2_736_669.0, 4_970_067.0, Some(84_184.0)));
    assert_eq!((time.ratio() * 1_000.0).round(), 551.0);
    assert_eq!((time.periods, time.expected_periods, time.own_extent), (7, 7, WorkExtent::Exact));
    assert_eq!((time.from.as_str(), time.until.as_str()), ("2030-05-05T22:00:00Z", UNTIL));
    let locks = over_day(&ranked, LOCKS).unwrap();
    assert_eq!((locks.own, locks.whole), (38_518.0, 39_650.0));
    // The hour itself still has its own share, and that isn't most of the time.
    let hour = ranked.share(&ranked.statements[0], WorkMeasure::Elapsed).unwrap();
    assert_eq!((hour.own, hour.whole, hour.periods), (230_476.0, 538_327.0, 1));
}

#[test]
fn an_hour_that_nobody_read_is_in_neither_sum() {
    let one = || hour_with(10.0, [300.0, 400.0], [0.0, 0.0]);
    let with = |hours: &[i64]| {
        let ranked = after(one(), hours.iter().map(|&hours| (hours, one())));
        over_day(&ranked, WorkMeasure::Elapsed).map(|share| (share.own, share.periods, share.expected_periods))
    };
    assert_eq!(with(&[1, 3]), Some((900.0, 3, 4)));
    assert_eq!(with(&[23]), Some((600.0, 2, 24)));
    assert_eq!(with(&[24]), None, "that is the same hour of the day before");
    assert_eq!(with(&[]), None);
}

#[test]
fn an_hour_that_only_has_a_limit_for_the_statement_makes_its_share_a_lowest_one() {
    use culprit_model::workload::share::OmittedStatements;
    let mut before = hour_with(10.0, [300.0, 400.0], [0.0, 0.0]);
    before.statements.clear();
    let left_out = RecordedWork { calls: 5.0, elapsed_ms: Some(400.0), ..RecordedWork::nothing() };
    before.omitted = Some(OmittedStatements {
        statements: 3,
        work: left_out.clone(),
        highest: left_out,
        ..OmittedStatements::nothing()
    });
    let ranked = after(hour_with(10.0, [300.0, 400.0], [0.0, 0.0]), [(1, before)]);
    let time = over_day(&ranked, WorkMeasure::Elapsed).unwrap();
    assert_eq!((time.own, time.whole, time.own_extent, time.calls), (300.0, 800.0, WorkExtent::AtLeast, None));
}
