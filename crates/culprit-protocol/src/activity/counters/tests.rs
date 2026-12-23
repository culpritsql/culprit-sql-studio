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
