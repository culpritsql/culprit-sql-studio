//! What a poll sees below the limit stays in its rows. It opens no incident and asks nothing.
use super::{
    ActivityObservation, DiagnosticCheckpoint, DiagnosticObservationUpdate, DiagnosticSignal, actor, frame, frame_for,
    lock_wait_actor, observe, page_waiter,
};
use culprit_model::Counter;
use culprit_portable_roster::engine_ids::POSTGRES;
use culprit_protocol::{ActivityBlockingStatus, ActivityWaitOwner};

fn page_waiters(first: u32, count: u32, waited_ms: u64) -> Vec<ActivityObservation> {
    (first..first + count).map(|id| page_waiter(&id.to_string(), waited_ms)).collect()
}

fn on_page(mut rows: Vec<ActivityObservation>, page: &str) -> Vec<ActivityObservation> {
    for row in &mut rows {
        row.wait.as_mut().unwrap().identified_resources[0].native.id = page.into();
    }
    rows
}

fn lock_waiters(first: u32, count: u32, waited_ms: u64) -> Vec<ActivityObservation> {
    let waiter = |id: u32| {
        let mut row = lock_wait_actor();
        row.key.session.id = id.to_string();
        row.blocking_status = ActivityBlockingStatus::Known;
        let wait = row.wait.as_mut().unwrap();
        wait.elapsed_ms = Some(Counter::new(waited_ms));
        wait.owners =
            vec![ActivityWaitOwner::Session { id: "51".into(), generation: Some(actor().key.session.generation) }];
        row
    };
    let mut rows: Vec<_> = (first..first + count).map(waiter).collect();
    let mut head = actor();
    head.wait = None;
    rows.push(head);
    rows
}

/// The incidents after each poll. A restarted collector knows only what the checkpoint says.
fn after(polls: Vec<(u64, Vec<ActivityObservation>, bool)>) -> Vec<DiagnosticObservationUpdate> {
    let mut before: Option<DiagnosticCheckpoint> = None;
    let mut updates = Vec::new();
    for (minute, rows, complete) in polls {
        let update = observe(&frame(minute, rows, complete), before.as_ref());
        before = Some(serde_json::from_slice(&serde_json::to_vec(&update.checkpoint).unwrap()).unwrap());
        updates.push(update);
    }
    updates
}

fn opens(update: &DiagnosticObservationUpdate) -> (usize, usize) {
    (update.checkpoint.episodes.len(), update.focuses.len())
}

#[test]
fn short_waits_of_four_sessions_open_nothing_and_ask_nothing() {
    for rows in [page_waiters(60, 4, 999), lock_waiters(60, 4, 999)] {
        for update in after(vec![(1, rows.clone(), true), (2, rows, true)]) {
            assert_eq!(opens(&update), (0, 0));
            assert!(update.revisions.is_empty());
        }
    }
}

#[test]
fn one_session_that_waits_for_a_second_opens_an_incident_in_the_first_poll() {
    for rows in [page_waiters(60, 1, 1_000), lock_waiters(60, 1, 1_000)] {
        assert_eq!(opens(&after(vec![(1, rows, true)])[0]), (1, 1));
    }
}

#[test]
fn five_sessions_open_one_incident_when_the_next_poll_sees_five_again() {
    for waiters in [page_waiters, lock_waiters] {
        let polls = after(vec![(1, waiters(60, 5, 3), true), (2, waiters(70, 5, 3), true)]);
        assert_eq!(polls.iter().map(opens).collect::<Vec<_>>(), [(0, 0), (1, 1)], "with other sessions");
        let polls =
            after(vec![(1, waiters(60, 5, 3), true), (2, waiters(60, 4, 3), true), (3, waiters(60, 5, 3), true)]);
        assert!(polls.iter().all(|poll| opens(poll) == (0, 0)), "only one poll in a row saw five");
    }
}

#[test]
fn five_sessions_on_two_pages_open_nothing() {
    let rows = || [page_waiters(60, 3, 3), on_page(page_waiters(70, 2, 3), "5:1:100")].concat();
    assert_eq!(opens(&after(vec![(1, rows(), true), (2, rows(), true)])[1]), (0, 0));
    let moved = after(vec![(1, page_waiters(60, 5, 3), true), (2, on_page(page_waiters(60, 5, 3), "5:1:100"), true)]);
    assert_eq!(opens(&moved[1]), (0, 0));
}

#[test]
fn a_poll_that_is_incomplete_between_two_others_changes_nothing() {
    let polls = after(vec![(1, page_waiters(60, 5, 3), true), (2, vec![], false), (3, page_waiters(70, 5, 3), true)]);
    assert_eq!(polls.iter().map(opens).collect::<Vec<_>>(), [(0, 0), (0, 0), (1, 1)]);
    let polls = after(vec![(1, page_waiters(60, 5, 3), true), (2, page_waiters(60, 5, 3), false)]);
    assert_eq!(opens(&polls[1]), (0, 0), "it doesn't confirm it either");
}

#[test]
fn an_open_incident_goes_on_with_shorter_waits() {
    let polls = after(vec![(1, page_waiters(60, 1, 1_000), true), (2, page_waiters(70, 1, 2), true)]);
    let [before, now] = [&polls[0], &polls[1]].map(|poll| &poll.checkpoint.episodes[0]);
    assert!(polls[1].checkpoint.episodes.len() == 1 && before.id == now.id && before.last_seen_at < now.last_seen_at);
}

/// PostgreSQL doesn't say how long a lock wait has lasted. Its poll doesn't name the blocker either.
#[test]
fn without_a_measured_time_the_same_request_has_to_wait_in_two_polls() {
    let waits = |request: &str| {
        let mut row = lock_waiters(60, 1, 0).remove(0);
        row.key.session.generation = "2020-01-01T11:50:00.000001Z".into();
        row.key.request.as_mut().unwrap().generation = request.into();
        row.blocking_status = ActivityBlockingStatus::Unknown;
        let wait = row.wait.as_mut().unwrap();
        (wait.elapsed_ms, wait.owners) = (None, vec![]);
        row
    };
    let poll = |minute, request| frame_for(minute, vec![waits(request)], true, POSTGRES, 5432);
    let first = observe(&poll(1, "2020-01-01T11:59:00.000001Z"), None);
    assert_eq!(opens(&first), (0, 0));
    let other = observe(&poll(2, "2020-01-01T11:59:30.000001Z"), Some(&first.checkpoint));
    assert_eq!(opens(&other), (0, 0), "the session waits again, for something new");
    let same = observe(&poll(2, "2020-01-01T11:59:00.000001Z"), Some(&first.checkpoint));
    assert_eq!(opens(&same), (1, 1));
    assert!(matches!(same.checkpoint.episodes[0].signal, DiagnosticSignal::LockWait { .. }));
}
