use super::{WaitCounterSnapshot, sources, wait_snapshot, waits};
use crate::facts::MssqlFact;
use culprit_protocol::wait_semantics::{counters::WaitCounterRead, snapshot::OwnWaitCounters};
use std::convert::Infallible;

/// What a host asks of the counters of a scan: the rules for every engine, those for these waits, and the engine's proof.
fn holds_up(counters: &WaitCounterSnapshot<Infallible>) -> bool {
    let WaitCounterSnapshot { scope, context, sources, observations, read_complete } = counters;
    let read = WaitCounterRead::checked(context.as_ref(), sources, observations, *read_complete);
    scope.is_none()
        && observations.iter().all(|row| row.matches_mechanism(&waits::RULES))
        && read.is_some_and(|read| MssqlFact::<(), (), ()>::proves(None, &read))
}

#[test]
fn wait_snapshot_preserves_scope_unknown_reset_and_inconsistent_wait_totals() {
    use crate::activity::WaitSample;
    use culprit_model::{Counter, MeasurementScope, ResetMarker, StateSourceCoverage};
    use culprit_protocol::{CollectionStop, ObservationReadContext};

    let sample = |name: &str, scope, tasks: u64, wait_ms: u64, signal_ms: u64| WaitSample {
        name: name.into(),
        scope,
        waiting_tasks_count: Counter::new(tasks),
        wait_time_ms: Counter::new(wait_ms),
        signal_wait_time_ms: Counter::new(signal_ms),
        max_wait_time_ms: Counter::new(wait_ms),
    };
    let collector_context = ObservationReadContext::Collector {
        observed_from: "2020-01-01T06:00:00Z".into(),
        observed_until: "2020-01-01T06:00:01Z".into(),
    };
    for scope in [MeasurementScope::Server, MeasurementScope::Database] {
        let bound = wait_snapshot(
            Ok(vec![
                sample("WRITELOG", scope, 9_007_199_254_740_993, 9_007_199_254_740_993, 2),
                sample("LOGBUFFER", scope, 1, 3, 1),
                sample("SLEEP_TASK", scope, 1, 2, 0),
                sample("BACKGROUND_NATIVE_WAIT", scope, 1, 1, 0),
            ]),
            Some(collector_context.clone()),
        );
        assert!(holds_up(&bound));
        assert_eq!(bound.context.as_ref(), Some(&collector_context));
        assert!(bound.read_complete);
        assert_eq!(bound.sources[0].records, 4);
        assert_eq!(bound.observations.len(), 4);
        assert_eq!(bound.observations[0].wait_time_ms, culprit_model::Counter::new(9_007_199_254_740_993));
        assert_eq!(bound.observations[0].waiting_tasks_count, culprit_model::Counter::new(9_007_199_254_740_993));
        assert!(bound.observations.iter().all(|row| row.scope == scope && row.reset == ResetMarker::Unknown));
        assert!(bound.observations.iter().any(|row| row.wait_type == "LOGBUFFER"));
    }

    // Empty and unconfirmed-shutdown coverages retain valid snapshot state without fabricating waits.
    for (result, coverage, expected_stop) in [
        (Ok(Vec::new()), StateSourceCoverage::collected(sources::WAITS.name.into(), 0), None),
        (
            Err(culprit_model::limits::timeout_error().with_detail(
                culprit_model::error::ErrorDetail::CollectionStopped(CollectionStop::CancellationUnconfirmed),
            )),
            StateSourceCoverage::unavailable(
                sources::WAITS.name.into(),
                culprit_model::ErrorCode::Timeout,
                Some(CollectionStop::CancellationUnconfirmed),
            ),
            Some(CollectionStop::CancellationUnconfirmed),
        ),
    ] {
        let expected_state = coverage.state;
        let bound = wait_snapshot(result, None);
        assert_eq!(bound.sources, vec![coverage]);
        assert!(holds_up(&bound));
        assert_eq!(bound.sources[0].state, expected_state);
        assert_eq!(bound.sources[0].stopped, expected_stop);
        assert!(bound.observations.is_empty());
        assert!(bound.read_complete);
    }

    // Signal wait exceeding total wait is retained as raw input with resource_wait_time_ms() == None.
    let inconsistent = wait_snapshot(Ok(vec![sample("WRITELOG", MeasurementScope::Server, 1, 1, 2)]), None);
    assert!(holds_up(&inconsistent));
    assert_eq!(inconsistent.observations[0].wait_time_ms, culprit_model::Counter::new(1));
    assert_eq!(inconsistent.observations[0].signal_wait_time_ms, culprit_model::Counter::new(2));
    assert_eq!(inconsistent.observations[0].resource_wait_time_ms(), None);
    assert_eq!(inconsistent.observations[0].reset, ResetMarker::Unknown);
}
