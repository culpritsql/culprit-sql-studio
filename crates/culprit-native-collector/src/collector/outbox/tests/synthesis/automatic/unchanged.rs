//! Several incidents in one diagnosis, of which only one has news.
use super::{
    answers::{SeenIncidents, analyze_all, real_analysis, slow_update},
    *,
};
use crate::capture_fixtures::current_request_work::mssql::{MssqlWorkCase, mssql_current_work_evidence};
use crate::collector::{
    answers::revisions,
    outbox::tests::{eviction, restored_diagnostics},
};
use culprit_core::telemetry::{DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticRevision};
use culprit_model::Counter;
use culprit_protocol::{DiagnosticAnalysisStatus, collector_fleet::DiagnosticAnalysisIssue};
use std::collections::BTreeMap;

/// Another request, which waits for the log.
fn waiting() -> ActivityObservation {
    let mut request = restored_diagnostics::observation();
    request.key.session.id = "62".into();
    restored_diagnostics::waits_for_the_log(request)
}

/// The turn of the question about this incident is still to come. The collector writes that down, and no reader needs it.
fn queue_question(update: &mut DiagnosticUpdate, incident: &str) {
    let mut episodes = update.checkpoint.episodes.iter_mut();
    let episode = episodes.find(|episode| episode.id == incident).expect("it goes on although this poll didn't see it");
    let mut next = episode.clone();
    (next.analysis, next.issue) = (DiagnosticAnalysisStatus::Deferred, Some(DiagnosticAnalysisIssue::Queued));
    let revision = DiagnosticRevision::between(Some(episode), next, update.analyzed_at.as_str()).unwrap().unwrap();
    assert!(!revision.episode.is_news());
    *episode = revision.episode.clone();
    update.revisions.push(revision);
}

/// For each analysis, the number of each published revision and of the one that it says was published before it.
fn published(seen: &SeenIncidents) -> Vec<BTreeMap<String, (u64, Option<u64>)>> {
    let of_one = |incident: &DerivedIncident| {
        let entry = &incident.entry;
        (entry.episode_id.clone(), (entry.revision.get(), entry.previous_revision.map(|before| before.get())))
    };
    seen.lock().unwrap().iter().map(|(incidents, ..)| incidents.iter().map(of_one).collect()).collect()
}

#[tokio::test]
async fn the_news_of_one_incident_publishes_no_other_one_of_the_same_diagnosis() {
    let temp = tempfile::tempdir().unwrap();
    let (_store, _owner, _contract, mut outbox) = eviction::remote_box(temp.path()).await;
    let seen = SeenIncidents::default();
    let analysis = real_analysis(&seen);
    install(&mut outbox, &analysis).await;
    let partition = mssql_current_work_evidence(MssqlWorkCase::Observed).0.partition;
    // A long request opens its incident in the second poll that sees it, and a wait for the log in the first one. The
    // third poll doesn't see the wait.
    for minute in 0..4 {
        let at = format!("2020-01-01T06:0{minute}:00Z");
        let mut requests = vec![slow_update()];
        requests.extend((minute != 2).then(waiting));
        for request in &mut requests {
            request.elapsed_ms = request.elapsed_ms.map(|ran| Counter::new(ran.get() + minute * 60_000));
        }
        eviction::activity_in_partition(&mut outbox, &at, requests, partition.clone()).await;
        let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
        let mut update = restored_diagnostics::pending_update(&input, &at);
        if minute == 2 {
            let waits = published(&seen).remove(0).into_keys().next().unwrap();
            queue_question(&mut update, &waits);
        }
        outbox.commit_diagnostics(input, update).await.unwrap();
        analyze_all(&outbox, &analysis).await;
    }

    let told = published(&seen);
    let [opened, both, one, again] = told.as_slice() else { panic!("one analysis for each poll: {told:?}") };
    let [waits] = opened.keys().collect::<Vec<_>>().try_into().expect("only the wait is an incident at first");
    let slow = both.keys().find(|incident| *incident != waits).expect("the second poll opens the other one");
    let of = |analysis: &BTreeMap<_, _>| [slow, waits].map(|incident: &String| analysis.get(incident).copied());
    assert_eq!(of(both), [Some((1, None)), Some((2, Some(1)))]);
    assert_eq!(revisions(&seen.lock().unwrap()[2].2).count(), 2, "the diagnosis has a step of both");
    assert_eq!(of(one), [Some((2, Some(1))), None], "a reader knows everything about the one that waits");
    assert_eq!(of(again), [Some((3, Some(2))), Some((4, Some(2)))], "the gap is named by the next one");
}
