//! A poll with blocked sessions, from the original rows to the words of the incident.
use super::super::{Explanation, IncidentExplanations};
use crate::{
    evidence::EvidenceCapture,
    telemetry::{DiagnosticEpisode, DiagnosticSignal, SourceObservation, TelemetryRecord},
    test_support::captures::{self, ReadOnlyFixture},
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{Counter, NativeIdentity, SharedResourceIdentity, SharedResourceKind, UtcInstant};
use culprit_protocol::{ActivityCondition, ActivityWaitOwner, SourcePartition, collector_fleet::ActivityPolicy};

/// Session 61 waits for session 64, which runs nothing and has a transaction open.
async fn idle_transaction() -> EvidenceCapture {
    let (mut source, mut rows) = captures::activity();
    let snapshot = source.observation.activity().unwrap().clone();
    source.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: source.target.engine(),
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("logical-database"),
            native: NativeIdentity::new("primary-replica"),
        }),
        epoch: snapshot.epoch.clone(),
    };
    let at = snapshot.at.clone();
    source.observation = SourceObservation::plain_activity(snapshot);
    let [TelemetryRecord::Activity(waiter), _, TelemetryRecord::Activity(blocker)] = rows.as_mut_slice() else {
        panic!("expected three sessions")
    };
    blocker.transaction_age_ms = Some(Counter::new(300_000));
    let session = blocker.key.session.clone();
    waiter.wait.as_mut().unwrap().owners =
        vec![ActivityWaitOwner::Session { id: session.id, generation: Some(session.generation) }];
    ReadOnlyFixture::capture_selected(source, rows, 1, &at, &[EvidenceFamily::ActivityObservations]).await
}

/// The incident that the row at this position opened.
fn incident(poll: &EvidenceCapture, position: usize, condition: ActivityCondition) -> Explanation {
    let poll = poll.verified_original().unwrap();
    let TelemetryRecord::Activity(row) = &poll.records()[position].row().record else { panic!("expected activity") };
    let policy = ActivityPolicy::default();
    let signal = DiagnosticSignal::Activity { key: row.key.clone(), condition, policy };
    let opened = UtcInstant::parse(&poll.source().observation.activity().unwrap().at).unwrap();
    let scope = poll.source().diagnostic_scope().unwrap();
    let episode = DiagnosticEpisode::start(scope, signal, opened, poll.reference(position).unwrap()).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    IncidentExplanations::new(&[&poll]).for_episode_in(&episode, &roster).unwrap()
}

#[tokio::test]
async fn an_idle_transaction_that_blocks_others_says_who_waited() {
    let said = incident(&idle_transaction().await, 2, ActivityCondition::IdleBlocker);
    let victims = said.victim_summary.expect("the session that waited").render();
    assert!(
        victims.starts_with(
            "One session waited for session 64. The longest measured wait was 40.0 s, by session 61. Session 61 came"
        ),
        "{victims}"
    );
    let mechanism = said.mechanism.expect("the open transaction").render();
    assert!(mechanism.contains("it still had an open transaction, which had begun 5 min earlier"), "{mechanism}");
    assert!(said.action.expect("the next step").render().contains("session 64"));
}
