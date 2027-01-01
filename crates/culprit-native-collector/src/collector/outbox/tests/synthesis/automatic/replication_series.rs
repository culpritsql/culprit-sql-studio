//! Every replication capture finds the ones before it, whoever wrote it and whether its member is known or not.

use super::*;
use crate::capture_fixtures::{
    galera::{GaleraCase, galera_evidence},
    group_replication::{GroupReplicationCase, group_replication_evidence},
    replication::{ReplicationCase, read_at, replication_evidence},
};

type Capture = (CollectionDescription, Vec<TelemetryRecord>);

/// The step of a controller that looked at this capture and found nothing to follow.
fn without_an_incident(input: &DiagnosticInput) -> DiagnosticUpdate {
    DiagnosticUpdate {
        step_id: digest(input.parent.capture.observation_id.as_bytes()),
        analyzed_at: culprit_model::UtcInstant::parse("2020-01-01T13:00:00Z").unwrap(),
        revisions: vec![],
        historical_episodes: vec![],
        checkpoint: DiagnosticCheckpoint {
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            target: input.controller_target().unwrap().clone(),
            input: input.parent.clone(),
            watches: Default::default(),
            episodes: vec![],
            ended: vec![],
            recorded: vec![],
        },
    }
}

#[tokio::test]
async fn a_replication_capture_keeps_and_finds_the_two_captures_before_it() {
    type Case = (&'static str, fn() -> Capture, bool);
    let cases: [Case; 4] = [
        ("Group Replication", || group_replication_evidence(GroupReplicationCase::Queued), true),
        ("Galera", || galera_evidence(GaleraCase::Queued), true),
        ("a MySQL channel", || replication_evidence(ReplicationCase::MySqlPurgedGtids), true),
        // Azure SQL doesn't say which member answered, so there is nothing to subtract, only something to look back at.
        ("an Azure SQL database", || replication_evidence(ReplicationCase::MssqlGeoLink), false),
    ];
    for (name, fixture, has_member) in cases {
        let temporary = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temporary);
        let seen = Arc::new(Mutex::new(vec![]));
        let observer = automatic(seen.clone(), None);
        install(&mut outbox, &observer).await;

        let mut before: Vec<DiagnosticCaptureRef> = Vec::new();
        for index in 0..4 {
            let (source, rows) = read_at(fixture(), &format!("12:{index}0"));
            let capture = original(&root, &captured_fixture(&mut outbox, source, rows).await);

            // Only the captures of a known member are subtracted from each other for an incident.
            let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
            assert_eq!(input.is_some(), has_member, "{name}, capture {index}");
            if let Some(input) = input {
                assert_eq!(input.parent, capture, "{name}, capture {index}");
                assert_eq!(input.replication_predecessors.len(), index.min(2), "{name}, capture {index}");
                let update = without_an_incident(&input);
                outbox.commit_diagnostics(input, update).await.unwrap();
            }

            for _ in 0..3 {
                turn(&outbox, &observer).await;
            }
            let seen = seen.lock().unwrap();
            let found = &seen.iter().find(|seen| seen.primary == capture).unwrap().context;
            let expected = &before[before.len().saturating_sub(2)..];
            assert_eq!(found.len(), expected.len(), "{name}, capture {index}");
            assert!(expected.iter().all(|earlier| found.contains(earlier)), "{name}, capture {index}");
            drop(seen);
            before.push(capture);
        }
    }
}
