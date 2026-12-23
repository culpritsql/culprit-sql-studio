use super::*;
use crate::collector::analytical::test_support::{LocalCaptureFixture, SourceAcquisitionCase};
use crate::collector::outbox::CompletedCaptureLookup;
use culprit_model::error_detail::OutboxProblem;
use culprit_model::{ErrorDetail, limits::OperationGuard};
use culprit_protocol::{CollectionBudget, CollectionSubject, OutboxCaptureState};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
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
async fn initial_absence_and_active_provisional_metadata_remain_unknown_and_cancellation_never_projects() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("outbox");
    let mut outbox =
        Outbox::create(crate::collector::capture::test_capture_admission(), &directory, Default::default()).unwrap();
    let lease = outbox
        .reserve_saved(
            "local-evidence",
            &request(),
            crate::collector::analytical::test_support::fixture_capture_route("local-evidence"),
        )
        .await
        .unwrap();
    let id = lease.identity().observation_id.clone();
    let assert_unsealed_is_hidden = || async {
        let guard = OperationGuard::new(Duration::from_secs(30)).unwrap();
        let denied = Outbox::with_inspected_manifest(
            &directory,
            crate::collector::outbox::ScopedCaptureLookup {
                route: crate::collector::analytical::test_support::fixture_capture_route("local-evidence"),
                observation_id: &id,
            },
            Default::default(),
            guard.handle(),
            (),
            |_| -> Result<()> { panic!("a scoped reader reached the unsealed projection") },
        )
        .await
        .unwrap_err();
        assert_eq!(denied.detail, Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture)));
    };
    assert!(inspect(&directory, "local-evidence", &id, Default::default()).await.unwrap().is_none());
    assert_unsealed_is_hidden().await;
    let files = crate::collector::record_verification::create_bound(
        crate::collector::capture::test_capture_admission(),
        lease.directory(),
        request(),
        lease.identity().clone(),
        None,
        lease.binding_seal(),
    )
    .unwrap();
    let provisional = inspect(&directory, "local-evidence", &id, Default::default()).await.unwrap().unwrap();
    assert!(!provisional.is_sealed());
    assert!(provisional.manifest().finished_at.is_none());
    assert_unsealed_is_hidden().await;
    let guard = OperationGuard::new(Duration::from_secs(5)).unwrap();
    let operation = guard.handle();
    drop(guard);
    let projected = Arc::new(AtomicBool::new(false));
    let called = projected.clone();
    assert!(
        Outbox::with_inspected_manifest(
            &directory,
            CompletedCaptureLookup { connection_id: "local-evidence", observation_id: &id },
            Default::default(),
            operation,
            (),
            move |_| {
                called.store(true, Ordering::SeqCst);
                Ok(())
            }
        )
        .await
        .is_err()
    );
    assert!(!projected.load(Ordering::SeqCst));
    drop(files);
    lease.finish().await.unwrap();
}
#[tokio::test]
async fn terminal_failure_seal_refuses_changed_bytes_and_cannot_be_reused_to_finish_the_same_revision() {
    let mut fixture = LocalCaptureFixture::source_acquisition(SourceAcquisitionCase::Failed).await;
    let id = fixture.manifest.capture.observation_id.clone();
    let directory = fixture.capture_directory.clone();
    assert!(
        crate::collector::record_verification::create(
            &directory,
            fixture.manifest.request.clone(),
            fixture.manifest.capture.clone(),
            None
        )
        .is_err(),
        "an existing sealed revision cannot reopen its writer directory"
    );
    let outbox = fixture.outbox.as_mut().unwrap();
    let duplicate = outbox
        .files
        .run(|| {
            move |files| {
                let entry = files.journal.capture(&id)?;
                files.finish(super::super::Reservation { entry, directory })
            }
        })
        .await;
    assert!(duplicate.is_err());
    let mut changed = fixture.manifest.clone();
    changed.source_queries += 1;
    std::fs::write(fixture.capture_directory.join("manifest.json"), serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(
        inspect(&fixture.directory, "local-evidence", &fixture.manifest.capture.observation_id, Default::default())
            .await
            .is_err()
    );
    assert_eq!(outbox.status(10, None).await.unwrap().entries[0].state, OutboxCaptureState::Incomplete);
}
#[tokio::test]
async fn sealing_and_journal_route_changes_between_original_read_and_recheck_refuse_without_retry() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut outbox =
        Outbox::create(crate::collector::capture::test_capture_admission(), &path, Default::default()).unwrap();
    let lease = outbox
        .reserve_saved(
            "local-evidence",
            &request(),
            crate::collector::analytical::test_support::fixture_capture_route("local-evidence"),
        )
        .await
        .unwrap();
    let id = lease.identity().observation_id.clone();
    let directory = lease.directory().to_owned();
    let files = crate::collector::record_verification::create_bound(
        crate::collector::capture::test_capture_admission(),
        &directory,
        request(),
        lease.identity().clone(),
        None,
        lease.binding_seal(),
    )
    .unwrap();
    let identity = read_identity(&path).unwrap();
    let journal = repository::Journal::open(&path.join("journal.sqlite3"), &identity.id, false).unwrap();
    let before = journal.capture(&id).unwrap();
    let seal = manifest_seal(&journal, &id).unwrap();
    let guard = OperationGuard::new(Duration::from_secs(5)).unwrap();
    let mut read = CompletedCaptureRead::source_overhead(
        CompletedCaptureLookup { connection_id: "local-evidence", observation_id: &id }.into(),
        Default::default(),
        guard.handle(),
    )
    .unwrap();
    let original = attempts::read_manifest_observed(&path, &journal, &before, &mut read).unwrap().unwrap();
    assert!(!original.sealed);
    files.finish(0).unwrap();
    lease.finish().await.unwrap();
    assert!(manifest_seal(&journal, &id).unwrap().is_some());
    assert!(recheck(&journal, &before, seal.as_deref()).is_err());
    let before = journal.capture(&id).unwrap();
    let seal = manifest_seal(&journal, &id).unwrap();
    let writer = rusqlite::Connection::open(path.join("journal.sqlite3")).unwrap();
    writer.execute("UPDATE captures SET connection='foreign' WHERE observation_id=?1", [&id]).unwrap();
    assert!(recheck(&journal, &before, seal.as_deref()).is_err());
}
