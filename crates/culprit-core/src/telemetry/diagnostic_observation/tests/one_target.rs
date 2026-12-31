//! The collector watches a database and also its server. Both polls see the same requests, and only one of the two has an
//! incident about each trouble.
use super::super::observe_one_of_several;
use super::{
    ActivityObservation, ActivityPolicy, DiagnosticActivityRow, DiagnosticCheckpoint, DiagnosticEpisode,
    DiagnosticLifecycle, DiagnosticObservationUpdate, NativeIdentity, actor, frame, frame_at, observe, page_waiter,
    request_memory::memory_actor,
};
use culprit_checks::blocking::{OnThisServer, OtherTarget};
use culprit_portable_roster::engine_ids::MSSQL;

/// The second poll of a database whose first one showed these requests. The server has incidents about the others.
fn second_poll(
    first: Vec<ActivityObservation>,
    second: Vec<ActivityObservation>,
    at_the_server: Option<&[DiagnosticEpisode]>,
) -> (DiagnosticCheckpoint, DiagnosticObservationUpdate) {
    let before = observe(&frame(1, first, true), None).checkpoint;
    let (source, input, rows) = frame(2, second, true);
    let rows: Vec<_> =
        rows.iter().map(|(reference, observation)| DiagnosticActivityRow { reference, observation }).collect();
    let on_this_server =
        at_the_server.map(|open| OnThisServer::Itself(Some(OtherTarget { answers: true, open: open.to_vec() })));
    let policy = ActivityPolicy::default();
    let limits = ((&policy).into(), on_this_server.as_ref());
    let update = observe_one_of_several(&source, &input, &rows, Some(&before), limits, "2020-01-01T01:00:00Z").unwrap();
    (before, update)
}

fn incidents_of_the_server(rows: Vec<ActivityObservation>) -> Vec<DiagnosticEpisode> {
    observe(&frame_at(1, 9, rows, true, MSSQL, 1433), None).checkpoint.episodes
}

fn waits_for_another_page() -> ActivityObservation {
    let mut row = page_waiter("52", 1_040);
    row.wait.as_mut().unwrap().identified_resources[0].native = NativeIdentity::new("5:1:100");
    row
}

/// The server's incident about a second page speaks for this database, too. That says nothing about the page whose incident
/// the database already has.
#[test]
fn an_open_incident_of_a_request_goes_on_beside_the_same_one_of_the_server() {
    let both = || vec![actor(), waits_for_another_page()];
    let of_the_server = incidents_of_the_server(both());
    assert_eq!(of_the_server.len(), 2);

    let (_, alone) = second_poll(vec![actor()], both(), None);
    assert_eq!(alone.checkpoint.episodes.len(), 2, "without the server, the database opens the second one");
    let (before, beside) = second_poll(vec![actor()], both(), Some(&of_the_server));
    let [goes_on] = beside.checkpoint.episodes.as_slice() else { panic!("{:?}", beside.checkpoint.episodes) };
    assert_eq!((&goes_on.id, goes_on.lifecycle), (&before.episodes[0].id, DiagnosticLifecycle::Active));
    assert_eq!(goes_on.seen_waits().unwrap().samples, 2, "this poll counts for it");
}

/// The server has the incident about one page. The second page is another trouble, although requests wait for both alike.
#[test]
fn an_incident_of_the_server_speaks_only_for_its_own_page() {
    let of_the_server = incidents_of_the_server(vec![actor()]);
    let [first_page] = of_the_server.as_slice() else { panic!("{of_the_server:?}") };
    let (_, beside) = second_poll(vec![], vec![actor(), waits_for_another_page()], Some(&of_the_server));
    let [own] = beside.checkpoint.episodes.as_slice() else { panic!("{:?}", beside.checkpoint.episodes) };
    assert_ne!(own.signal, first_page.signal);
}

/// Only the whole server can be short of query memory. As soon as it has an incident about that, the one of the database ends
/// and says where it goes on.
#[test]
fn an_open_incident_about_a_shortage_of_the_server_goes_on_there() {
    let of_the_server = incidents_of_the_server(vec![memory_actor()]);
    let (before, beside) = second_poll(vec![memory_actor()], vec![memory_actor()], Some(&of_the_server));
    let [revision] = beside.revisions.as_slice() else { panic!("{:?}", beside.revisions) };
    let ended = &revision.episode;
    assert_eq!((&ended.id, ended.lifecycle), (&before.episodes[0].id, DiagnosticLifecycle::Resolved));
    assert_eq!(ended.goes_on_in.as_ref().map(|other| &other.id), Some(&of_the_server[0].id));

    // Whoever stores it comes to the same result, and only with the poll that showed it.
    let proof = ended.recovery.as_ref().unwrap();
    let (poll, later) = (frame(2, vec![memory_actor()], true), frame(3, vec![memory_actor()], true));
    assert!(ended.matches_recovery_header(proof, &poll.0, &poll.1, None));
    assert!(!ended.matches_recovery_header(proof, &later.0, &poll.1, None));
}
