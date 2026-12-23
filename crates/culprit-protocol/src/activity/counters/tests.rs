use crate::ActivityProgress;
use crate::activity::ActivityCounters;

#[test]
fn unknown_counters_remain_unknown_and_resets_are_not_progress() {
    let zero = ActivityCounters { cpu_ms: Some("0".into()), ..ActivityCounters::default() };
    assert_eq!(ActivityCounters::default().progress(&ActivityCounters::default()), ActivityProgress::Unknown);
    assert_eq!(zero.progress(&zero), ActivityProgress::NoObservedCounterChange);
    let padded_zero = ActivityCounters { cpu_ms: Some("00".into()), ..ActivityCounters::default() };
    assert_eq!(zero.progress(&padded_zero), ActivityProgress::NoObservedCounterChange);
    let high = ActivityCounters { cpu_ms: Some("9007199254740993".into()), ..ActivityCounters::default() };
    assert_eq!(high.progress(&zero), ActivityProgress::ChangedCounters);
    assert_eq!(zero.progress(&high), ActivityProgress::Unknown);
}
