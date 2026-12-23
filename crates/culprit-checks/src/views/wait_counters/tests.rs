use super::*;
use culprit_model::{Counter, ErrorCode};

const SOURCE: &str = "waits";

fn counter(wait_type: &str, total: u64, signal: u64) -> WaitCounterObservation {
    WaitCounterObservation {
        mechanism: None,
        source: SOURCE.into(),
        wait_type: wait_type.into(),
        scope: MeasurementScope::Server,
        reset: ResetMarker::Unknown,
        waiting_tasks_count: Counter::new(3),
        wait_time_ms: Counter::new(total),
        signal_wait_time_ms: Counter::new(signal),
        max_wait_time_ms: Counter::new(total),
    }
}

fn report(source: StateSourceCoverage, rows: &[WaitCounterObservation], complete: bool) -> WaitCounterReport {
    explain(WaitCounterRead::checked(None, &[source], rows, complete).unwrap(), []).unwrap()
}

/// A read that lost rows can't say how the server waited as a whole.
#[test]
fn an_incomplete_read_is_partial() {
    let rows = [counter("LOCK", 50, 10)];
    let told = |source, rows: &[_], complete| {
        let report = report(source, rows, complete);
        let source = &report.sources[0];
        (report.summary, source.state, source.reason.as_ref().map(ToString::to_string))
    };
    let partial = t!("view.wait_counters.summary.partial");
    let whole = told(StateSourceCoverage::collected(SOURCE.into(), 1), &rows, true);
    assert_ne!(whole.0, partial);
    assert_eq!((whole.1, whole.2), (SourceState::Collected, None));
    let cut = told(StateSourceCoverage::observed(SOURCE.into(), 1, false), &rows, true);
    let reason = Some(t!("view.wait_counters.source.partial"));
    assert_eq!(cut, (partial.clone(), SourceState::Partial, reason), "the server had more than it gave");
    let lost = told(StateSourceCoverage::collected(SOURCE.into(), 2), &rows, false);
    assert_eq!(lost, (partial.clone(), SourceState::Partial, Some(t!("view.wait_counters.limit.read"))));
    let denied = told(StateSourceCoverage::unavailable(SOURCE.into(), ErrorCode::PermissionDenied, None), &[], true);
    let reason = Some(t!("view.wait_counters.source.unavailable"));
    assert_eq!(denied, (partial, SourceState::Unavailable, reason));
    let empty = told(StateSourceCoverage::collected(SOURCE.into(), 0), &[], true);
    assert_eq!(empty, (t!("view.wait_counters.summary.empty"), SourceState::Empty, None));
}

#[test]
fn a_long_list_is_shortened_and_still_counted() {
    let shown = |count: usize| {
        let rows: Vec<_> = (0..count).map(|at| counter(&format!("WAIT_{at}"), 50, 10)).collect();
        let report = report(StateSourceCoverage::collected(SOURCE.into(), count as u32), &rows, true);
        let limited = report.limitations.contains(&t!("view.wait_counters.limit.presentation"));
        assert_eq!(limited, report.entries_limited);
        (report.observed_rows as usize, report.presented_rows as usize, limited)
    };
    const MOST: usize = MAX_WAIT_COUNTER_ENTRIES;
    assert_eq!(shown(MOST), (MOST, MOST, false));
    assert_eq!(shown(MOST + 1), (MOST + 1, MOST, true));
}

/// A counter with more signal wait than wait is contradictory. Its difference is unknown, not zero.
#[test]
fn a_wait_without_a_resource_share_says_so() {
    let entry = |total, signal| {
        let rows = [counter("LOCK", total, signal)];
        let entry = report(StateSourceCoverage::collected(SOURCE.into(), 1), &rows, true).entries.remove(0);
        let said = entry.explanation.contains(&t!("view.wait_counters.issue.signal_exceeds_total"));
        (entry.resource_wait_time_ms, entry.issues, said)
    };
    assert_eq!(entry(50, 50), (Some(Counter::new(0)), Vec::new(), false));
    assert_eq!(entry(50, 51), (None, vec![WaitCounterIssue::SignalExceedsTotal], true));
}
