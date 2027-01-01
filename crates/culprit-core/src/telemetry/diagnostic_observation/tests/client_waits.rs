//! Requests that wait for their client, beside others that wait for the same session or for nothing.
mod uncounted;

use super::{
    ActivityObservation, DiagnosticEpisode, DiagnosticObservationUpdate, DiagnosticSignal, EngineId,
    client_output_actor, frame_for,
    limits::{after, lock_waiters, resource_waiters},
    observe, of_a_known_process,
    request_memory::reserve,
};
use culprit_model::{Counter, NativeIdentity, plan::ActivityClient};
use culprit_portable_roster::engine_ids::MSSQL;
use culprit_protocol::{
    ActivityWaitClass, DiagnosticLifecycle, NativeRecordIdentity,
    activity::ActivityCounters,
    blocking::{ClientWait, KnownClient},
};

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
    let of_each = |update: &DiagnosticObservationUpdate| {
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

/// One request of an application that has read so many pages. If that stays the same, its client has stopped.
fn of(application: &str, session: u32, reads: u64) -> ActivityObservation {
    let mut row = client(&MSSQL, "ASYNC_NETWORK_IO", Some(304), reads);
    row.key.session.id = session.to_string();
    row.client = Some(ActivityClient {
        application: Some(application.into()),
        user: Some("shop".into()),
        host: Some(format!("app-{}", session % 3).as_str().into()),
    });
    row
}

/// The incidents of a poll about clients: the application, the request that opened each, how many waited, and whether
/// it has something to ask.
fn of_clients(update: &DiagnosticObservationUpdate) -> Vec<(String, String, u32, bool)> {
    let told = |episode: &DiagnosticEpisode| {
        let DiagnosticSignal::ClientResultOutput { key, client, .. } = &episode.signal else { return None };
        let name = match client {
            Some(ClientWait { client: KnownClient::Program { application, .. }, .. }) => application.to_string(),
            Some(ClientWait { client: KnownClient::Statement { id }, .. }) => id.id.clone(),
            None => String::new(),
        };
        let waiting = episode.seen_waits().map_or(1, |seen| seen.waiting);
        Some((name, key.session.id.clone(), waiting, episode.has_owed_question()))
    };
    let mut all: Vec<_> = update.checkpoint.episodes.iter().filter_map(told).collect();
    all.sort();
    all
}

#[test]
fn an_application_that_hangs_is_one_incident_with_one_question_and_another_one_beside_it_has_its_own() {
    let rows = || {
        let mut rows: Vec<_> = (100..580).map(|session| of("shop-api", session, 7)).collect();
        rows.push(of("reports", 900, 7));
        rows
    };
    let poll = |minute| of_a_known_process(frame_for(minute, rows(), true, MSSQL, 1433));
    let first = observe(&poll(1), None);
    assert!(of_clients(&first).is_empty());
    let expected = [("reports".into(), "900".into(), 1, true), ("shop-api".into(), "100".into(), 480, true)];
    assert_eq!(of_clients(&observe(&poll(2), Some(&first.checkpoint))), expected);
}

#[test]
fn requests_belong_together_by_their_application_or_else_by_their_statement() {
    let row = |session: u32, application: Option<&str>, statement: Option<&str>| {
        let mut row = of(application.unwrap_or_default(), session, 7);
        row.statement_identity = statement.map(NativeIdentity::new);
        row
    };
    let rows = [
        row(60, Some("shop-api"), Some("A")),
        row(61, Some("shop-api"), Some("B")),
        row(62, Some("reports"), Some("A")),
        row(63, None, Some("A")),
        row(64, None, Some("A")),
        row(65, None, Some("B")),
        row(66, None, None),
        row(67, None, None),
    ];
    let polls = after(vec![(1, rows.to_vec(), true), (2, rows.to_vec(), true)]);
    let found = of_clients(&polls[1]);
    let found: Vec<_> = found.iter().map(|(name, by, waiting, _)| (name.as_str(), by.as_str(), *waiting)).collect();
    let alone = [("", "66", 1), ("", "67", 1)];
    let shared = [("A", "63", 2), ("B", "65", 1), ("reports", "62", 1), ("shop-api", "60", 2)];
    assert_eq!(found, [alone.as_slice(), &shared].concat());
}

/// The application goes on working. Its other requests wait for it for a moment in every poll.
#[test]
fn an_incident_goes_on_with_the_next_request_that_has_stopped_and_ends_after_fifteen_minutes_without_one() {
    let shown_by = |update: &DiagnosticObservationUpdate| {
        let [episode] = update.checkpoint.episodes.as_slice() else { panic!("one incident") };
        let NativeRecordIdentity::Activity(key) = &episode.latest.native_key else { panic!("a request shows it") };
        (episode.id.clone(), key.session.id.clone())
    };
    let busy = |minute: u64| (minute, vec![of("shop-api", 70, minute * 700), of("shop-api", 71, minute * 900)], true);
    let mut polls = vec![
        (1, vec![of("shop-api", 60, 7), of("shop-api", 61, 7)], true),
        (2, vec![of("shop-api", 60, 7), of("shop-api", 61, 7)], true),
        (3, vec![of("shop-api", 61, 7)], true),
    ];
    polls.extend((4..=19).map(busy));
    let polls = after(polls);
    let (opened, first) = shown_by(&polls[1]);
    assert_eq!(first, "60");
    assert_eq!(shown_by(&polls[2]), (opened.clone(), "61".into()), "60 has given up, and 61 still waits");
    for poll in &polls[3..17] {
        assert!(poll.revisions.is_empty() && shown_by(poll) == (opened.clone(), "61".into()));
    }
    let [ended] = polls[17].revisions.as_slice() else { panic!("fifteen quiet minutes end it") };
    assert_eq!((&ended.episode.id, ended.episode.lifecycle), (&opened, DiagnosticLifecycle::Resolved));
    assert!(polls[18].checkpoint.episodes.is_empty());
}
