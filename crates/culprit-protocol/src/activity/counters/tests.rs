use crate::ActivityProgress;
use crate::activity::ActivityCounters;
use culprit_model::Counter;

#[test]
fn unknown_counters_remain_unknown_and_resets_are_not_progress() {
    let zero = ActivityCounters { cpu_ms: Some(Counter::new(0)), ..ActivityCounters::default() };
    assert_eq!(ActivityCounters::default().progress(&ActivityCounters::default()), ActivityProgress::Unknown);
    assert_eq!(zero.progress(&zero), ActivityProgress::NoObservedCounterChange);
    let high = ActivityCounters { cpu_ms: Some(Counter::new(9_007_199_254_740_993)), ..ActivityCounters::default() };
    assert_eq!(high.progress(&zero), ActivityProgress::ChangedCounters);
    assert_eq!(zero.progress(&high), ActivityProgress::Unknown);
}

#[test]
fn a_statement_that_sends_rows_makes_progress_and_one_whose_client_takes_none_does_not() {
    let sent = |rows| ActivityCounters { rows_sent: Some(Counter::new(rows)), ..ActivityCounters::default() };
    assert_eq!(sent(11).progress(&sent(10)), ActivityProgress::ChangedCounters);
    assert_eq!(sent(10).progress(&sent(10)), ActivityProgress::NoObservedCounterChange);
    assert_eq!(sent(10).progress(&ActivityCounters::default()), ActivityProgress::Unknown);
}
