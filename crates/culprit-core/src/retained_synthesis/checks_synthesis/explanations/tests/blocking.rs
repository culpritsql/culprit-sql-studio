//! A poll with blocked sessions, from the original rows to the words of the incident.
use super::super::{Explanation, IncidentExplanations};
use crate::{
    evidence::EvidenceCapture,
    telemetry::{ActivityObservation, DiagnosticEpisode, DiagnosticSignal, SourceObservation, TelemetryRecord},
    test_support::captures::{self, ReadOnlyFixture},
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{
    ActivityKey, Counter, NativeActivityIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    UtcInstant,
    derived_diagnosis::DerivedParticipantRole,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityCondition, ActivityWaitOwner, CollectionStop, DiagnosticAnalysisStatus,
    SourcePartition,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
    derived_diagnosis::participants::DerivedParticipant,
};

/// Session 61 waits for session 64, which runs nothing and has a transaction open. Session 63 can stand between them.
async fn idle_transaction(between: bool) -> EvidenceCapture {
    poll(between, true).await
}

async fn poll(between: bool, texts: bool) -> EvidenceCapture {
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
    let [TelemetryRecord::Activity(waiter), TelemetryRecord::Activity(middle), TelemetryRecord::Activity(blocker)] =
        rows.as_mut_slice()
    else {
        panic!("expected three sessions")
    };
    blocker.transaction_age_ms = Some(Counter::new(300_000));
    let waits_for = |row: &mut ActivityObservation, session: &NativeActivityIdentity| {
        let (id, generation) = (session.id.clone(), Some(session.generation.clone()));
        row.blocking_status = ActivityBlockingStatus::Known;
        row.wait.as_mut().unwrap().owners = vec![ActivityWaitOwner::Session { id, generation }];
    };
    waits_for(waiter, if between { &middle.key.session } else { &blocker.key.session });
    if between {
        waits_for(middle, &blocker.key.session);
    }
    if !texts {
        for row in [waiter, middle, blocker] {
            row.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
        }
    }
    ReadOnlyFixture::capture_selected(source, rows, 1, &at, &[EvidenceFamily::ActivityObservations]).await
}

/// The incident that the row at this position opened.
fn incident(poll: &EvidenceCapture, position: usize, condition: ActivityCondition) -> Explanation {
    let policy = ActivityPolicy::default();
    explained(poll, position, |key| DiagnosticSignal::Activity { key, condition, policy }, None)
}

fn explained(
    poll: &EvidenceCapture,
    position: usize,
    signal: impl FnOnce(ActivityKey) -> DiagnosticSignal,
    unread: Option<DiagnosticAnalysisIssue>,
) -> Explanation {
    let poll = poll.verified_original().unwrap();
    let TelemetryRecord::Activity(row) = &poll.records()[position].row().record else { panic!("expected activity") };
    let signal = signal(row.key.clone());
    let opened = UtcInstant::parse(&poll.source().observation.activity().unwrap().at).unwrap();
    let scope = poll.source().diagnostic_scope().unwrap();
    let mut episode = DiagnosticEpisode::start(scope, signal, opened, poll.reference(position).unwrap()).unwrap();
    if unread.is_some() {
        episode.analysis = DiagnosticAnalysisStatus::Deferred;
        episode.issue = unread;
    }
    let roster = culprit_portable_roster::builtin_roster();
    IncidentExplanations::new(&[&poll]).for_episode_in(&episode, &roster).unwrap()
}

#[tokio::test]
async fn an_idle_transaction_that_blocks_others_says_who_waited() {
    let said = incident(&idle_transaction(false).await, 2, ActivityCondition::IdleBlocker);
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

#[tokio::test]
async fn a_blocked_blocker_leads_to_the_session_where_the_chain_begins() {
    let said = incident(&idle_transaction(true).await, 0, ActivityCondition::Blocked);
    let mechanism = said.mechanism.expect("the blocking session").render();
    for expected in [
        "named session 63 as the one that blocked it. Session 63 was itself waiting for session 64.",
        "The chain begins with session 64. Session 64 ran nothing at that moment, but it still had an open transaction, \
         which had begun 5 min earlier.",
    ] {
        assert!(mechanism.contains(expected), "{mechanism}");
    }
    assert!(said.action.expect("the next step").render().contains("session 64"));
}

/// No later question was answered, so all of it comes from the poll that opened the incident.
#[tokio::test]
async fn the_first_poll_alone_names_everybody_in_the_chain_and_who_waited_for_whom() {
    let said = incident(&idle_transaction(true).await, 0, ActivityCondition::Blocked);
    let taken = &said.participants;
    let with = |role: DerivedParticipantRole| -> Vec<&str> {
        taken.entries.iter().filter(|one| one.is(role)).map(DerivedParticipant::id).collect()
    };
    assert_eq!((taken.entries.len(), with(DerivedParticipantRole::HeadBlocker)), (3, vec!["64"]));
    assert_eq!(with(DerivedParticipantRole::IntermediateBlocker), ["63"]);
    assert_eq!(with(DerivedParticipantRole::Affected).len(), 2);
    let edges: Vec<_> = taken.edges.iter().map(|edge| (edge.waiter.as_str(), edge.blocker_id().unwrap())).collect();
    assert_eq!(edges, [("61", "63"), ("63", "64")]);
    assert!(taken.is_valid() && said.culprits.is_empty(), "nobody is blamed by a chain alone");
}

/// The read of the texts can wait, be refused because of the load, or be cut off. None of that costs the chain.
#[tokio::test]
async fn an_incident_without_the_texts_keeps_its_chain_and_says_what_is_missing() {
    let named = poll(true, false).await;
    let stopped = |stopped| DiagnosticAnalysisIssue::SourceUnavailable { code: None, stopped: Some(stopped) };
    let lock_wait = |key| DiagnosticSignal::LockWait { key, head: None };
    for (issue, expected) in [
        (DiagnosticAnalysisIssue::Queued, "The SQL of these statements is on its way."),
        (stopped(CollectionStop::Pressure), "The server was too busy for this follow-up, so it wasn't sent."),
        (stopped(CollectionStop::CancellationUnconfirmed), "the server hasn't confirmed that it stopped."),
    ] {
        let said = explained(&named, 0, lock_wait, Some(issue));
        let limits: Vec<_> = said.limitations.iter().map(|limit| limit.render()).collect();
        assert!(limits.iter().any(|limit| limit.contains(expected)), "{limits:?}");
        assert_eq!((said.participants.entries.len(), said.participants.edges.len()), (3, 2));
    }
    let said = explained(&poll(true, true).await, 0, lock_wait, Some(DiagnosticAnalysisIssue::Queued));
    assert!(!said.limitations.iter().any(|limit| limit.render().contains("SQL of these")), "nothing is missing");
}
