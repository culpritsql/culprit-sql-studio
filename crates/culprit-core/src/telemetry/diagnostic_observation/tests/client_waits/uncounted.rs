//! Requests that wait for their client on a server that says neither what they do nor how long they wait, and on a server
//! that is watched as a whole.
use super::{super::frame_for, client_output_actor, stopped};
use crate::telemetry::{
    ActivityObservation, DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticSignal, SourceObservation,
    activity_frame::tests::instance_source,
    diagnostic_observation::tests::{from_changed_source, observe},
};
use culprit_model::{ActivityScopeBasis, Counter, EngineId, plan::ActivityClient};
use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES, YUGABYTE};
use culprit_protocol::{ActivityCondition, blocking::KnownClient};

/// A backend of PostgreSQL that sends a result, after so many minutes. YSQL has the same process.
fn sends_rows(ran: u64) -> ActivityObservation {
    let mut row = client_output_actor(&POSTGRES, "Client: ClientWrite");
    row.scope = ActivityScopeBasis::SessionDatabase;
    row.command = None;
    row.elapsed_ms = Some(Counter::new(ran * 60_000));
    row.wait.as_mut().unwrap().elapsed_ms = None;
    row.client = Some(ActivityClient {
        application: Some("reports".into()),
        user: Some("shop".into()),
        host: Some("app-1".into()),
    });
    row
}

/// The same request, while it does something else.
fn works(ran: u64) -> ActivityObservation {
    ActivityObservation { wait: None, ..sends_rows(ran) }
}

/// The incidents after each of these polls, one a minute.
fn incidents(engine: &EngineId, polls: impl IntoIterator<Item = ActivityObservation>) -> Vec<Vec<DiagnosticEpisode>> {
    let mut before: Option<DiagnosticCheckpoint> = None;
    let mut all = Vec::new();
    for (row, minute) in polls.into_iter().zip(1..) {
        let update = observe(&frame_for(minute, vec![row], true, engine.clone(), 5432), before.as_ref());
        all.push(update.checkpoint.episodes.clone());
        before = Some(update.checkpoint);
    }
    all
}

/// What each of them is about, and in how many polls it was seen.
fn told(episodes: &[DiagnosticEpisode]) -> Vec<(&'static str, u32)> {
    let one = |episode: &DiagnosticEpisode| match &episode.signal {
        DiagnosticSignal::ClientResultOutput { .. } => ("client", episode.seen_waits().unwrap().samples),
        DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. } => ("time", 0),
        other => panic!("{other:?}"),
    };
    episodes.iter().map(one).collect()
}

#[test]
fn a_request_that_always_waits_for_its_client_has_one_incident_as_soon_as_it_takes_too_long() {
    for engine in [POSTGRES, YUGABYTE] {
        let polls = incidents(&engine, (1..=7).map(sends_rows));
        let told: Vec<_> = polls.iter().map(|poll| told(poll)).collect();
        let nothing = || vec![];
        let expected = [vec![("client", 5)], vec![("client", 6)], vec![("client", 7)]];
        assert_eq!(told[..4], [nothing(), nothing(), nothing(), nothing()], "{engine:?}");
        assert_eq!(told[4..], expected, "{engine:?}");
        let DiagnosticSignal::ClientResultOutput { client: Some(client), .. } = &polls[4][0].signal else { panic!() };
        let whose = KnownClient::Program { login: "shop".into(), application: "reports".into() };
        assert_eq!(client.client, whose, "{engine:?}");
    }
}

#[test]
fn a_request_that_one_poll_found_at_work_has_only_the_incident_about_its_time() {
    let polls = (1..=7).map(|ran| if ran == 3 { works(ran) } else { sends_rows(ran) });
    let polls = incidents(&POSTGRES, polls);
    let told: Vec<_> = polls.iter().map(|poll| told(poll)).collect();
    assert!(told[..4].iter().all(Vec::is_empty), "{told:?}");
    assert!(told[4..].iter().all(|poll| *poll == [("time", 0)]), "{told:?}");
}

/// The collector has just started. Two polls say too little about the client, and nothing about the time comes before.
#[test]
fn a_request_that_takes_too_long_from_the_first_poll_on_needs_three_of_them() {
    let polls = incidents(&POSTGRES, (30..=32).map(sends_rows));
    assert_eq!(polls.iter().map(|poll| told(poll)).collect::<Vec<_>>(), [vec![], vec![], vec![("client", 3)]]);
}

#[test]
fn one_request_never_gets_a_second_incident() {
    let mut unnamed = sends_rows(7);
    unnamed.client = None;
    for later in [works(7), unnamed] {
        let polls = incidents(&POSTGRES, (1..=6).map(sends_rows).chain([later, sends_rows(8), sends_rows(9)]));
        let opened = &polls[5][0].id;
        for poll in &polls[6..] {
            assert_eq!(poll.iter().map(|episode| &episode.id).collect::<Vec<_>>(), [opened]);
        }
    }
}

/// The rows of such a poll belong to the server, whatever their database.
#[test]
fn a_stopped_client_of_a_server_that_is_watched_as_a_whole_has_an_incident_too() {
    let whole = instance_source(1);
    let mut before: Option<DiagnosticCheckpoint> = None;
    let mut seen = Vec::new();
    for minute in 1..=3 {
        let mut poll = frame_for(minute, vec![stopped(304)], true, MSSQL, 1433);
        let row = &mut poll.2[0].1;
        (row.scope, row.database) = (ActivityScopeBasis::InstanceMember, Some("orders".into()));
        let frame = from_changed_source(poll, |source| {
            (source.target, source.partition) = (whole.target.clone(), whole.partition.clone());
            let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!() };
            let SourceObservation::Activity { snapshot: of_whole, .. } = &whole.observation else { panic!() };
            (snapshot.scope, snapshot.population) = (of_whole.scope, of_whole.population);
            (snapshot.epoch, snapshot.database_writable) = (of_whole.epoch.clone(), None);
        });
        let update = observe(&frame, before.as_ref());
        seen.push(update.checkpoint.episodes.iter().filter(|one| one.signal.waits_for_client()).count());
        before = Some(update.checkpoint);
    }
    assert_eq!(seen, [0, 1, 1]);
}
