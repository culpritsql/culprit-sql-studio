use super::*;

#[test]
fn a_statement_that_used_up_its_own_time_is_told_from_one_that_the_whole_read_cut_off() {
    let most = Some(Duration::from_millis(1_000));
    for (elapsed_ms, statement_timeout, limit) in [
        (999.0, most, TimeLimit::Capture),
        (1_000.0, most, TimeLimit::Statement),
        (1_001.0, most, TimeLimit::Statement),
        (1_001.0, None, TimeLimit::Capture),
    ] {
        assert_eq!(reached_limit(elapsed_ms, statement_timeout), limit, "{elapsed_ms} {statement_timeout:?}");
    }
}

#[test]
fn the_error_of_a_read_without_a_capture_says_where_it_stopped_and_whether_that_was_confirmed() {
    let read = StoppedRead::at_limit(TimeLimit::Statement);
    for (stop, stop_confirmed) in [(CollectionStop::TimedOut, true), (CollectionStop::CancellationUnconfirmed, false)] {
        let error = locate_stop::<()>(Err(stop.error()), Some(read.clone())).unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), stop);
        let expected = StoppedRead { stop_confirmed, ..read.clone() };
        assert_eq!(error.diagnostic().unwrap().stopped_read, Some(expected));
    }
    let unknown = locate_stop::<()>(Err(CollectionStop::TimedOut.error()), None).unwrap_err();
    assert!(unknown.diagnostic().is_none_or(|diagnostic| diagnostic.stopped_read.is_none()));
    assert_eq!(locate_stop(Ok(1), Some(read)).unwrap(), 1);
}

#[test]
fn a_read_names_each_load_that_it_measured_once() {
    use culprit_model::{LimitedResource, MeasuredLoad, MeasurementScope};
    let load = |scope, resource| MeasuredLoad { scope, resource };
    let cpu = load(MeasurementScope::Database, LimitedResource::Cpu);
    let of_server = load(MeasurementScope::Server, LimitedResource::Cpu);
    let workers = load(MeasurementScope::Database, LimitedResource::Workers);
    let mut state = State::default();
    state.measured_loads.record(ReadLoads::passed(vec![cpu, cpu, of_server]));
    state.measured_loads.record(ReadLoads::passed(vec![of_server, workers]));
    assert_eq!(state.measured_loads.passed, [cpu, of_server, workers]);
}
