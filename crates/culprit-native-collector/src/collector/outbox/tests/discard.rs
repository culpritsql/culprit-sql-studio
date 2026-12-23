use super::*;
use crate::collector::capture::test_capture_admission;
use culprit_model::error_detail::OutboxProblem;
use culprit_protocol::{CollectionStatus, OutboxLimits, SourceShutdown};

#[tokio::test]
async fn operator_discard_reclaims_quota_without_reusing_the_revision() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let limits = OutboxLimits { max_captures: 1, ..OutboxLimits::default() };
    let mut outbox = Outbox::create(test_capture_admission(), &path, limits).unwrap();
    let lease = outbox.reserve("fixture", &request()).await.unwrap();
    let id = lease.identity().clone();
    let directory = lease.directory().to_owned();
    crate::collector::record_verification::create(&directory, request(), id.clone(), None).unwrap().finish(0).unwrap();
    lease.finish().await.unwrap();
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 1);
    assert_eq!(kind(&outbox.reserve("fixture", &request()).await.err().unwrap()), OutboxProblem::CapturesFull);

    outbox.discard_incomplete(&id.observation_id).await.unwrap();
    assert!(!directory.exists());
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 0);
    let next = outbox.reserve("fixture", &request()).await.unwrap();
    assert_ne!(next.identity().revision, id.revision);
}

#[tokio::test]
async fn recovery_finishes_an_interrupted_operator_discard_without_touching_ready_or_unsettled_captures() {
    let root = tempfile::tempdir().unwrap();
    let (path, mut outbox) = box_at(&root);
    let ready = complete(&mut outbox).await.capture.observation_id;
    assert!(outbox.discard_incomplete(&ready).await.is_err());
    let lease = outbox.reserve("fixture", &request()).await.unwrap();
    let failed = lease.identity().observation_id.clone();
    let directory = lease.directory().to_owned();
    let manifest = crate::collector::record_verification::create(&directory, request(), lease.identity().clone(), None)
        .unwrap()
        .finish(0)
        .unwrap();
    assert!(matches!(manifest.status, CollectionStatus::Incomplete(_)));
    lease.finish().await.unwrap();
    outbox
        .files
        .run(|| {
            let failed = failed.clone();
            move |files| {
                files.journal.check_discard(&failed)?;
                files.journal.record_discard(&failed)
            }
        })
        .await
        .unwrap();
    drop(outbox);

    let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    assert!(!directory.exists());
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 1);
    outbox.verify(&ready).await.unwrap();

    let mut lease = outbox.reserve("another", &request()).await.unwrap();
    let unsettled = lease.identity().observation_id.clone();
    lease.source_started().await.unwrap();
    lease.source_closed(SourceShutdown::Unconfirmed).await.unwrap();
    lease.finish().await.unwrap();
    let refused = outbox.discard_incomplete(&unsettled).await.unwrap_err();
    assert_eq!(kind(&refused), OutboxProblem::SourceUnconfirmed);
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 2);
}
