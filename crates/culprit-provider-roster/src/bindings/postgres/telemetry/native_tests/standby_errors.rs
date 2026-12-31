//! The ordinary Operational capture and outbox controller must agree with a real standby cancellation.

use culprit_postgres_knowledge::{
    replication_errors::PostgresReplicationError, secondary_recovery::PostgresRecoveryConflictKind,
};

use super::owned_fixture::capture_reserved;
use culprit_core::telemetry::*;
use culprit_native_collector::collector::{
    diagnostics::{DiagnosticPolicies, analyze_pending},
    outbox::Outbox,
};
use culprit_postgres_provider::native_test_support::ReadableSecondaryFixture;
use culprit_protocol::{CollectionBudget, CollectionSubject, OutboxLimits, collector_fleet::ActivityPolicy};

/// From so many new ones between two reads on, a counter of conflicts opens an incident.
const NEW_ERRORS: usize = 10;
const LOCK: PostgresReplicationError =
    PostgresReplicationError::Recovery { conflict: PostgresRecoveryConflictKind::Lock };

/// One cancelled query is normal on a standby. This one cancels a query after a few seconds.
#[tokio::test]
#[ignore = "requires the owned physical PostgreSQL standby and its native recovery deadline"]
async fn one_lock_conflict_stays_in_the_captures_and_ten_open_one_incident() {
    ReadableSecondaryFixture::run("standby-error-interval", 19, |fixture| Box::pin(verify(fixture))).await;
}

async fn verify(fixture: &mut ReadableSecondaryFixture) {
    fixture.prepare().await;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("outbox");
    let mut outbox = Outbox::create(
        culprit_native_collector::collector::capture::test_capture_admission(),
        &path,
        OutboxLimits::default(),
    )
    .unwrap();
    let policies =
        DiagnosticPolicies::for_activity("owned-native-parent", CollectionSubject::Database, ActivityPolicy::default())
            .unwrap();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget::default(),
    };
    let mut captured = Vec::new();
    for read in 0..4 {
        if read == 1 {
            fixture.begin_replay_conflict().await;
            fixture.await_native_conflict().await;
        }
        if read == 2 {
            fixture.hold_by_many(NEW_ERRORS).await;
            fixture.begin_replay_conflict().await;
            fixture.await_conflicts_of_many().await;
        }
        let raw = capture_reserved(&mut outbox, &fixture.specification, request.clone(), &fixture.cancellation).await;
        captured.push(raw);
        assert_eq!(analyze_pending(&mut outbox, &policies, &fixture.cancellation, 1, None).await.unwrap(), 1);
    }
    let evidence: Vec<_> = captured.iter().map(|read| read.original_evidence()).collect();
    let increases = evidence.windows(2).map(|pair| {
        let changes = super::error_intervals(&pair[0], &pair[1]);
        changes.iter().map(|change| (change.error, change.increase().unwrap())).collect::<Vec<_>>()
    });
    let expected = [vec![(LOCK, 1)], vec![(LOCK, NEW_ERRORS as u64)], vec![]];
    assert_eq!(increases.collect::<Vec<_>>(), expected, "the captures keep every conflict");
    let changes = evidence.windows(2).flat_map(|pair| super::error_intervals(&pair[0], &pair[1]));
    assert!(
        changes.into_iter().all(|change| change.reset_at.is_none()),
        "nobody has ever reset them, as on most servers"
    );

    let captures: Vec<_> = captured.iter().map(|read| &read.manifest.capture).collect();
    let mut incidents = 0;
    for entry in outbox.status(16, None).await.unwrap().entries {
        let CollectionSelection::Diagnostics { parent, .. } = &entry.request.selection else { continue };
        let id = entry.capture.observation_id;
        let dest = directory.path().join(&id);
        let manifest = outbox.verify(&id).await.unwrap();
        Outbox::replay(
            std::sync::Arc::new(culprit_postgres_provider::native_test_support::inspection::roster()),
            &path,
            &id,
            &dest,
        )
        .await
        .unwrap();
        for file in manifest.files {
            for line in std::fs::read_to_string(dest.join(&file.file)).unwrap().lines() {
                let exported: ExportedRecord = serde_json::from_str(line).unwrap();
                let TelemetryRecord::Operational(row) = exported.record else { continue };
                let culprit_core::ObservationBody::DiagnosticRevision(revision) = row.body else { continue };
                let Some(CounterIncidentInterval::Postgres(interval)) = revision.episode.signal.counter_interval()
                else {
                    continue;
                };
                assert_eq!((interval.error, interval.increase()), (LOCK, Some(NEW_ERRORS as u64)));
                assert_eq!(interval.subject, fixture.specification.database.as_deref().unwrap());
                assert_eq!(&parent.capture, captures[2]);
                assert_eq!(&interval.before.reference.capture, captures[1]);
                assert_eq!(&interval.after.reference.capture, captures[2]);
                assert!(revision.inputs.contains(&interval.before.reference));
                assert!(revision.inputs.contains(&interval.after.reference));
                incidents += 1;
            }
        }
    }
    assert_eq!(incidents, 1, "neither the single conflict nor the unchanged total opens one");
}
