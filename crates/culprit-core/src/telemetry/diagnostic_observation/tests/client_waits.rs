//! A request that waits for its client, beside others that wait for the same session or for nothing.
use super::{
    ActivityObservation, DiagnosticSignal, EngineId, client_output_actor,
    limits::{after, lock_waiters, resource_waiters},
    request_memory::reserve,
};
use culprit_model::Counter;
use culprit_portable_roster::engine_ids::MSSQL;
use culprit_protocol::{ActivityWaitClass, activity::ActivityCounters};

fn client(engine: &EngineId, native_wait: &str, waited_ms: Option<u64>, logical_reads: u64) -> ActivityObservation {
    let mut row = client_output_actor(engine, native_wait);
    row.wait.as_mut().unwrap().elapsed_ms = waited_ms.map(Counter::new);
    row.request_counters = Some(ActivityCounters {
        cpu_ms: Some(Counter::new(2_063)),
        logical_reads: Some(Counter::new(logical_reads)),
        ..ActivityCounters::default()
    });
    row
}

/// What SQL Server says of a client that has stopped: its wait starts again every two seconds.
fn stopped(waited_ms: u64) -> ActivityObservation {
    client(&MSSQL, "ASYNC_NETWORK_IO", Some(waited_ms), 246_998)
}

/// Whom each poll has an incident about, the client's with a star.
fn incidents(polls: Vec<Vec<ActivityObservation>>) -> Vec<Vec<String>> {
    let polls = polls.into_iter().zip(1..).map(|(rows, minute)| (minute, rows, true)).collect();
    let about = |signal: &DiagnosticSignal| {
        let star = if matches!(signal, DiagnosticSignal::ClientResultOutput { .. }) { "*" } else { "" };
        format!("{}{star}", signal.activity_key().unwrap().session.id)
    };
    let of_each = |update: &super::DiagnosticObservationUpdate| {
        let mut all: Vec<_> = update.checkpoint.episodes.iter().map(|episode| about(&episode.signal)).collect();
        all.sort();
        all
    };
    after(polls).iter().map(of_each).collect()
}

#[test]
fn a_stopped_client_has_an_incident_from_the_second_poll_on_and_a_slow_one_has_none() {
    assert_eq!(
        incidents(vec![vec![stopped(304)], vec![stopped(558)], vec![stopped(7)]]),
        [vec![], vec!["51*"], vec!["51*"]]
    );
    let slow = |reads| vec![client(&MSSQL, "ASYNC_NETWORK_IO", Some(1_711), reads)];
    assert_eq!(incidents(vec![slow(245_793), slow(246_504), slow(247_216)]), [Vec::<String>::new(), vec![], vec![]]);
}

#[test]
fn whoever_waits_for_the_lock_of_a_stopped_client_has_the_incident_at_once_and_the_only_one() {
    let poll = |waited_ms, client_waited_ms| {
        let mut rows = lock_waiters(60, 1, waited_ms);
        rows.pop();
        rows.push(stopped(client_waited_ms));
        rows
    };
    let polls = vec![poll(1_000, 304), poll(61_000, 558), poll(121_000, 1_994)];
    assert_eq!(incidents(polls), [["60"], ["60"], ["60"]]);
    let polls = vec![poll(20, 304), poll(20, 558)];
    assert_eq!(incidents(polls), [vec![], vec!["51*"]], "nobody waits long enough for an incident about the lock");
}

#[test]
fn whoever_waits_for_the_memory_of_a_stopped_client_has_the_only_incident() {
    let poll = |waited_ms, reserved: Option<u64>| {
        let mut rows = resource_waiters(ActivityWaitClass::ExecutionGrant, 60, 1, waited_ms);
        let mut holder = stopped(304);
        if let Some(reserved) = reserved {
            reserve(&mut holder, reserved);
        }
        rows.push(holder);
        rows
    };
    let much = Some(85_512 * 1_024);
    assert_eq!(incidents(vec![poll(1_000, much), poll(61_000, much)]), [["60"], ["60"]]);
    for without in [None, Some(0)] {
        let polls = vec![poll(1_000, without), poll(61_000, without)];
        assert_eq!(incidents(polls), [vec!["60"], vec!["51*", "60"]], "the others don't wait for it");
    }
}
