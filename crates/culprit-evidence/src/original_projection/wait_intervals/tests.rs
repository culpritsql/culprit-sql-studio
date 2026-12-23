use super::*;
use crate::original_projection::tests::receipt;
use culprit_model::error_detail::CollectionStop;

const FIRST: &str = "2026-03-01T04:00:00Z";
const MIDDLE: &str = "2026-03-01T04:30:00Z";
const LAST: &str = "2026-03-01T05:00:00Z";

fn reading(name: &str, scope: MeasurementScope, count: u64) -> WaitCounterObservation {
    WaitCounterObservation {
        source: "native".into(),
        wait_type: name.into(),
        mechanism: None,
        scope,
        reset: ResetMarker::Generation("process".into()),
        waiting_tasks_count: culprit_model::Counter::new(count),
        wait_time_ms: culprit_model::Counter::new(count),
        signal_wait_time_ms: culprit_model::Counter::new(1),
        max_wait_time_ms: culprit_model::Counter::new(2),
    }
}

fn include<'a>(selected: &mut WaitIntervals<'a>, sequence: &str, time: &str, rows: &'a [WaitCounterObservation]) {
    selected
        .include(
            receipt(sequence, "owner", "1", sequence),
            &WindowNativeClock::from_bounds(time, time, false),
            true,
            rows.iter().map(|row| (row, WaitClass::Storage)),
        )
        .unwrap();
}

#[test]
fn an_ambiguous_endpoint_cannot_supply_a_baseline_by_manifest_or_caller_order() {
    let a = [reading("io", MeasurementScope::Database, 3)];
    let b = [reading("io", MeasurementScope::Database, 4)];
    let c = [reading("io", MeasurementScope::Database, 9)];
    for [first, second] in [[&a, &b], [&b, &a]] {
        let mut selected = WaitIntervals::default();
        include(&mut selected, "1", FIRST, first);
        include(&mut selected, "2", "2026-03-01T05:00:00+01:00", second);
        include(&mut selected, "3", LAST, &c);
        assert!(selected.finish(&|| Ok(())).unwrap().is_empty());
    }
}

#[test]
fn absent_unknown_and_restarted_counters_break_continuity() {
    let a = [reading("io", MeasurementScope::Database, 3)];
    let c = [reading("io", MeasurementScope::Database, 9)];
    for reset in [None, Some(ResetMarker::Unknown), Some(ResetMarker::Generation("new".into()))] {
        let middle: Vec<_> = reset
            .into_iter()
            .map(|reset| WaitCounterObservation { reset, ..reading("io", MeasurementScope::Database, 5) })
            .collect();
        let mut selected = WaitIntervals::default();
        include(&mut selected, "1", FIRST, &a);
        include(&mut selected, "2", MIDDLE, &middle);
        include(&mut selected, "3", LAST, &c);
        assert!(selected.finish(&|| Ok(())).unwrap().is_empty());
    }
}

#[test]
fn mixed_scopes_keep_separate_intervals_and_exact_ties_keep_native_order() {
    let before = [
        reading("z", MeasurementScope::Database, 4),
        reading("a", MeasurementScope::Database, 4),
        reading("io", MeasurementScope::Server, 4),
    ];
    let after = before.clone().map(|row| reading(&row.wait_type, row.scope, 8));
    let mut selected = WaitIntervals::default();
    include(&mut selected, "1", FIRST, &before);
    selected
        .include(
            receipt("2", "owner", "1", "2"),
            &WindowNativeClock::from_bounds(LAST, LAST, false),
            false,
            after.iter().map(|row| (row, WaitClass::Storage)),
        )
        .unwrap();
    let intervals = selected.finish(&|| Ok(())).unwrap();
    let [database, server] = intervals.as_slice() else { panic!("expected two scoped intervals") };
    assert_eq!(database.scope, MeasurementScope::Database);
    assert_eq!(server.scope, MeasurementScope::Server);
    assert!(!server.read_complete && !database.read_complete);
    assert_eq!(database.waits.len(), 2);
    assert_eq!(database.waits[0].wait_type.as_deref(), Some("z"));
    assert_eq!(database.waits[1].wait_type.as_deref(), Some("a"));
    assert_eq!(server.waits.len(), 1);
    assert_eq!(server.waits[0].wait_type.as_deref(), Some("io"));
    assert_eq!(server.waits[0].max_wait_ms, Some(2));
}

#[test]
fn cancellation_between_pairs_does_not_publish_a_successful_prefix() {
    let rows = [reading("io", MeasurementScope::Database, 4)];
    let mut selected = WaitIntervals::default();
    for (sequence, time) in [("1", FIRST), ("2", MIDDLE), ("3", LAST)] {
        include(&mut selected, sequence, time, &rows);
    }
    let visits = std::cell::Cell::new(0);
    let stopped = selected
        .finish(&|| {
            visits.set(visits.get() + 1);
            if visits.get() == 3 {
                return Err(CollectionStop::Cancelled.error());
            }
            Ok(())
        })
        .unwrap_err();
    assert_eq!(stopped.detail, CollectionStop::Cancelled.error().detail);
}
