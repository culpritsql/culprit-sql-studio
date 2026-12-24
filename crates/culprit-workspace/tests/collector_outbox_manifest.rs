use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::{ErrorDetail, limits::OperationGuard};
use culprit_model::{error_detail::OutboxProblem, plan::digest};
use culprit_native_collector::collector::{
    analytical::test_support::{LocalCaptureFixture, SourceAcquisitionCase, fixture_capture_route},
    outbox::{CompletedCaptureBudget, CompletedCaptureLookup, InspectedCaptureManifest, Outbox},
};
use culprit_protocol::ArchiveOutbox;
use culprit_protocol::{CollectionBudget, CollectionSubject, OutboxCaptureState};
use std::{path::Path, sync::Arc};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    }
}
async fn inspect(
    path: &Path,
    connection: &str,
    id: &str,
    budget: CompletedCaptureBudget,
) -> Result<Option<InspectedCaptureManifest>> {
    let guard = OperationGuard::new(budget.timeout).unwrap();
    Outbox::with_inspected_manifest(
        path,
        CompletedCaptureLookup { connection_id: connection, observation_id: id },
        budget,
        guard.handle(),
        (),
        Ok,
    )
    .await
}
#[tokio::test]
async fn sealed_success_failure_and_native_debt_are_independent_from_ready_publication_and_next_attempt_identity() {
    for case in [SourceAcquisitionCase::Complete, SourceAcquisitionCase::Failed, SourceAcquisitionCase::Unconfirmed] {
        let mut fixture = LocalCaptureFixture::source_acquisition(case).await;
        let original = inspect(
            &fixture.directory,
            "local-evidence",
            &fixture.manifest.capture.observation_id,
            CompletedCaptureBudget::default(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(original.is_sealed());
        assert_eq!(original.manifest().capture, fixture.manifest.capture);
        assert_eq!(original.sha256(), digest(&std::fs::read(fixture.capture_directory.join("manifest.json")).unwrap()));
        let outbox = fixture.outbox.as_mut().unwrap();
        let status = outbox.status(10, None).await.unwrap();
        assert_eq!(status.ready, u32::from(case == SourceAcquisitionCase::Complete));
        assert_eq!(status.source_debts, u32::from(case == SourceAcquisitionCase::Unconfirmed));
        if case != SourceAcquisitionCase::Complete {
            assert_eq!(status.entries[0].state, OutboxCaptureState::Incomplete);
            assert!(outbox.verify(&fixture.manifest.capture.observation_id).await.is_err());
            assert!(ArchiveOutbox::next_archive(&outbox.delivery(), 1).await.unwrap().is_empty());
        }
        if case == SourceAcquisitionCase::Failed {
            assert!(original.manifest().description.is_none());
            let next = outbox
                .reserve_saved("local-evidence", &request(), fixture_capture_route("local-evidence"))
                .await
                .unwrap();
            assert_ne!(next.identity(), &fixture.manifest.capture);
            next.finish().await.unwrap();
        }
        if case == SourceAcquisitionCase::Unconfirmed {
            assert!(
                outbox
                    .reserve_saved("local-evidence", &request(), fixture_capture_route("local-evidence"))
                    .await
                    .is_err()
            );
        }
    }
}
#[tokio::test]
async fn original_connection_and_byte_deadline_budgets_apply_without_payload_reads_or_an_exclusive_capture_owner() {
    let fixture = LocalCaptureFixture::source_acquisition(SourceAcquisitionCase::Complete).await;
    let id = &fixture.manifest.capture.observation_id;
    assert!(inspect(&fixture.directory, "foreign", id, CompletedCaptureBudget::default()).await.is_err());
    let bytes = std::fs::metadata(fixture.capture_directory.join("manifest.json")).unwrap().len();
    let exact = inspect(
        &fixture.directory,
        "local-evidence",
        id,
        CompletedCaptureBudget { max_bytes: bytes, ..Default::default() },
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(exact.bytes_read(), bytes);
    assert!(
        inspect(
            &fixture.directory,
            "local-evidence",
            id,
            CompletedCaptureBudget { max_bytes: bytes - 1, ..Default::default() }
        )
        .await
        .is_err()
    );
    for file in &fixture.manifest.files {
        std::fs::remove_file(fixture.capture_directory.join(&file.file)).unwrap();
    }
    assert!(
        inspect(&fixture.directory, "local-evidence", id, CompletedCaptureBudget::default()).await.unwrap().is_some()
    );
    assert_eq!(
        Outbox::open(Arc::new(culprit_portable_roster::builtin_roster()), &fixture.directory).err().unwrap().detail,
        Some(ErrorDetail::Outbox(OutboxProblem::Locked))
    );
}
