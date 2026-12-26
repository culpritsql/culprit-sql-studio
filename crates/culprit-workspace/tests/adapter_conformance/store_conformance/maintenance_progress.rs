use super::*;
use culprit_model::{error_detail::DeliveryProblem, identity::FocusedRequestMembership};
use culprit_postgres_knowledge::family::maintenance_command::MaintenanceCommand;
use culprit_protocol::TelemetryStream;
use std::sync::atomic::Ordering;

pub mod non_index;

const FAMILY: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];

pub async fn native_maintenance_progress_preserves_original_actor_scope_role_phase_and_unknown_completion<
    H: StoreEvidenceHarness,
>() {
    for (source, records) in crate::capture_fixtures::maintenance_progress::maintenance_progress_evidence_cases() {
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        let before = fixture.recovery.object_reads.load(Ordering::SeqCst);
        fixture.replies(vec![fixture.rows.clone()]);
        let capture =
            fixture.reader().read_capture(&fixture.range, FAMILY, EvidenceReadBudget::default(), None).await.unwrap();
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
        let (snapshot, result) =
            capture.source().observation.maintenance_progress_result().expect("native maintenance source");
        assert_eq!(snapshot.dataset, SnapshotDataset::MaintenanceProgress);
        assert!(result.focus.is_some());
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), before);
        for row in capture.records() {
            let (actor, command, index_ref, encoded) = match &row.row().record {
                TelemetryRecord::Operational(culprit_core::Observation {
                    body:
                        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                            culprit_postgres_knowledge::facts::PostgresFact::MaintenanceProgress(point),
                        )),
                    ..
                }) => (&point.actor, point.command, point.index_reference(), serde_json::to_string(point).unwrap()),
                TelemetryRecord::Operational(culprit_core::Observation {
                    body:
                        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Yugabyte(
                            culprit_yugabyte_knowledge::evidence::YugabyteFact::MaintenanceProgress(point),
                        )),
                    ..
                }) => (&point.actor, point.command, point.index_reference(), serde_json::to_string(point).unwrap()),
                _ => panic!("native maintenance point"),
            };
            assert_eq!(actor, result.expected_actor().unwrap());
            if command == MaintenanceCommand::Cluster {
                assert_eq!(index_ref.unwrap().id, "16422");
            } else {
                assert!(index_ref.is_none(), "native zero or missing index remains unresolved");
            }
            assert!(!encoded.contains("completed_at"));
        }
    }
}

pub async fn an_archive_gap_keeps_the_original_positive_progress_and_native_membership_immutable<
    H: StoreEvidenceHarness,
>() {
    let (source, records) =
        crate::capture_fixtures::maintenance_progress::maintenance_progress_evidence_cases().remove(0);
    let fixture = Fixture::new::<H>(source.clone(), records).await;
    fixture.replies(vec![vec![]]);
    let before = fixture.recovery.object_reads.load(Ordering::SeqCst);
    let capture =
        fixture.reader().read_capture(&fixture.range, FAMILY, EvidenceReadBudget::default(), None).await.unwrap();
    assert!(!capture.is_read_complete());
    assert!(capture.records().is_empty());
    assert_eq!(capture.source(), &source);
    assert_eq!(capture.gaps().len(), 1);
    assert_eq!(capture.gaps()[0].reason, EvidenceGapReason::MissingRows);
    let (snapshot, result) =
        capture.source().observation.maintenance_progress_result().expect("native maintenance source");
    assert_eq!(snapshot.records, 1);
    assert_eq!(result.membership, FocusedRequestMembership::Observed);
    assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), before);
}

pub async fn changed_actor_object_or_work_is_rejected_before_recovery_can_replace_original_evidence<
    H: StoreEvidenceHarness,
>() {
    let (source, records) =
        crate::capture_fixtures::maintenance_progress::maintenance_progress_evidence_cases().remove(0);
    let fixture = Fixture::new::<H>(source, records).await;
    let before = fixture.recovery.object_reads.load(Ordering::SeqCst);
    *fixture.recovery.fault.lock().unwrap() = Fault::None;
    let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
    let column = schema.columns().iter().position(|column| column.name == "Details").unwrap();
    for (pointer, value) in [
        ("/actor/request/generation", json!("recycled-request")),
        ("/statement/id", json!("another-statement")),
        ("/relation_oid", json!("16500")),
        ("/work/progress/blocks_total", json!("9007199254740992")),
        ("/observed_at", json!("2020-01-01T11:00:00Z")),
    ] {
        let mut rows = fixture.rows.clone();
        let mut details: Value = serde_json::from_str(rows[0][column].as_str().unwrap()).unwrap();
        *details.pointer_mut(pointer).expect("native point field") = value;
        rows[0][column] = json!(serde_json::to_string(&details).unwrap());
        fixture.replies(vec![rows]);
        let error = fixture
            .reader()
            .read_capture(
                &fixture.range,
                FAMILY,
                EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..Default::default() },
                Some(fixture.recovery.as_ref()),
            )
            .await
            .unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)), "{pointer}");
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), before);
    }
}
