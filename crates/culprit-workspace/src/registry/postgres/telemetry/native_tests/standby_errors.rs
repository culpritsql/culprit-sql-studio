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

#[tokio::test]
#[ignore = "requires the owned physical PostgreSQL standby and its native recovery deadline"]
async fn scheduled_captures_report_the_native_lock_conflict_once() {
    ReadableSecondaryFixture::run("standby-error-interval", |fixture| Box::pin(verify(fixture))).await;
}

async fn verify(fixture: &mut ReadableSecondaryFixture) {
    fixture.prepare().await;
    fixture.establish_database_statistics_epoch().await;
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
    let mut captures = Vec::new();
    for _ in 0..3 {
        if captures.len() == 1 {
            fixture.begin_replay_conflict().await;
            fixture.await_native_conflict().await;
        }
        let raw = capture_reserved(&mut outbox, &fixture.specification, request.clone(), &fixture.cancellation).await;
        captures.push(raw.manifest.capture);
        assert_eq!(analyze_pending(&mut outbox, &policies, &fixture.cancellation, 1, None).await.unwrap(), 1);
    }
    let mut count = 0;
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
                let Some(interval) = revision.episode.signal.postgres_error_interval() else { continue };
                assert_eq!(
                    interval.error,
                    PostgresReplicationError::Recovery { conflict: PostgresRecoveryConflictKind::Lock }
                );
                assert_eq!(interval.increase(), Some(1));
                assert_eq!(interval.subject, fixture.specification.database.as_deref().unwrap());
                assert_eq!(parent.capture, captures[1]);
                assert_eq!(interval.before.reference.capture, captures[0]);
                assert_eq!(interval.after.reference.capture, captures[1]);
                assert!(revision.inputs.contains(&interval.before.reference));
                assert!(revision.inputs.contains(&interval.after.reference));
                count += 1;
            }
        }
    }
    assert_eq!(count, 1, "the following unchanged native total cannot open another incident");
}
