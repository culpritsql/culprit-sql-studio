//! A reservation for which nothing was sent.
use super::failed_reads::reserve_for;
use super::*;
use crate::collector::outbox::tests::box_at;
use culprit_protocol::connection_control::AttemptPurpose;

/// A saved read that has its place in the outbox and its files, and hasn't started.
async fn prepared(outbox: &mut Outbox) -> crate::collector::outbox::CaptureLease<'_> {
    let lease = reserve_for(outbox, AttemptPurpose::Baseline).await;
    let identity = lease.identity().clone();
    crate::collector::record_verification::create_bound(
        capture::test_capture_admission(),
        lease.directory(),
        original_request(),
        identity,
        None,
        lease.binding_seal(),
    )
    .unwrap();
    assert!(lease.directory().join("manifest.json").exists());
    lease
}

#[tokio::test]
async fn a_reservation_that_sent_nothing_gives_its_room_and_its_files_back() {
    let root = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&root);
    let mut earlier = None;
    for confirmed_quiet in [false, true] {
        let mut lease = prepared(&mut outbox).await;
        let (identity, directory) = (lease.identity().clone(), lease.directory().to_owned());
        assert_ne!(identity.revision, earlier, "a revision is used once");
        earlier = identity.revision;
        if confirmed_quiet {
            lease.source_started().await.unwrap();
            lease.source_closed(SourceShutdown::Quiescent).await.unwrap();
        }
        lease.withdraw().await.unwrap();
        assert!(!directory.exists());
        let status = outbox.status(10, None).await.unwrap();
        assert_eq!((status.captures, status.charged_bytes, status.connection_controls_pending), (0, 0, 0));
    }
}

#[tokio::test]
async fn a_read_that_may_still_run_keeps_its_reservation() {
    for unconfirmed in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let (_, mut outbox) = box_at(&root);
        let mut lease = prepared(&mut outbox).await;
        let directory = lease.directory().to_owned();
        lease.source_started().await.unwrap();
        if unconfirmed {
            lease.source_closed(SourceShutdown::Unconfirmed).await.unwrap();
        }
        let refused = lease.withdraw().await.unwrap_err();
        assert_eq!(refused.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::SourceUnconfirmed)));
        assert!(directory.join("manifest.json").exists());
        assert_eq!(outbox.status(10, None).await.unwrap().captures, 1);
    }
}

#[tokio::test]
async fn a_process_that_ends_before_the_start_leaves_no_read_that_may_still_run() {
    for while_withdrawing in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let (path, mut outbox) = box_at(&root);
        let lease = prepared(&mut outbox).await;
        let id = lease.identity().observation_id.clone();
        drop(lease);
        if while_withdrawing {
            outbox.files.run(|| move |files| files.remove_capture_files(&id)).await.unwrap();
        }
        drop(outbox);

        let mut outbox = Outbox::open(capture::test_capture_admission(), &path).unwrap();
        let recovery = outbox.recover().await.unwrap();
        assert_eq!((recovery.interrupted, recovery.source_debts), (1, 0));
        assert!(outbox.unsettled().await.unwrap().is_empty());
        let status = outbox.status(10, None).await.unwrap();
        assert_eq!((status.unfinished, status.unconfirmed_sources), (0, 0));
        reserve_for(&mut outbox, AttemptPurpose::Baseline).await;
    }
}
