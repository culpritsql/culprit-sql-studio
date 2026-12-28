use crate::collector::delivery::{
    driver::DeliveryPolicy,
    file_sink::FileTelemetrySink,
    journal::DeliveryJournal,
    object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects},
    recovery::{RecoveryStore, stage_and_commit},
    tests::{contract, prepared},
    worker::{DeliveryJournals, DeliveryWorker},
};
use crate::collector::outbox::Outbox;
use culprit_evidence::delivery::recovery::{RecoveryOrder, RecoveryRead as _};
use culprit_protocol::OutboxLimits;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn a_fresh_delivery_journal_publishes_remote_ranges_after_all_original_local_state_is_lost() {
    let remote = tempfile::TempDir::new().unwrap();
    let original = tempfile::TempDir::new().unwrap();
    let store = Arc::new(
        ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&remote.path().join("recovery")),
            contract(),
        )
        .await
        .unwrap(),
    );
    let owner = store.acquire().await.unwrap();
    let first = prepared(original.path(), 1);
    stage_and_commit(&*store, &owner, None, &first).await.unwrap();
    let second = prepared(original.path(), 2);
    let ids = [&first, &second].map(|range| range.manifest().range_id.clone());
    stage_and_commit(&*store, &owner, Some(&ids[0]), &second).await.unwrap();
    drop(first);
    drop(second);
    drop(original);
    let volume = tempfile::TempDir::new().unwrap();
    let admission = crate::collector::capture::test_capture_admission();
    let mut outbox =
        Outbox::create_remote(admission, &volume.path().join("outbox"), OutboxLimits::default(), store.id()).unwrap();
    outbox.recover().await.unwrap();
    let journals = ["archive", "analytical"].map(|name| volume.path().join(name));
    for path in &journals {
        DeliveryJournal::create(path, contract()).unwrap();
    }
    let sink = FileTelemetrySink::create(&remote.path().join("warehouse"), contract(), store.clone()).unwrap();
    let policy = DeliveryPolicy { visibility_delay_ms: 1, retry_delay_ms: 1, ..Default::default() };
    let mut now = 0;
    // Each turn is a new process, so a restart that forgets the progress sends a range twice.
    while !store.pending_ranges(None, 128, RecoveryOrder::OldestFirst).await.unwrap().range_ids.is_empty() {
        assert!(now < 60_000, "delivery makes no progress");
        let [mut archive, mut analytical] =
            journals.each_ref().map(|path| DeliveryJournal::open(path, contract()).unwrap());
        let mut worker = DeliveryWorker::new(
            outbox.delivery(),
            DeliveryJournals { archive: &mut archive, analytical: &mut analytical },
            &*store,
            &sink,
            owner.clone(),
            contract(),
            policy,
        )
        .unwrap();
        worker.work_once(now, &CancellationToken::new(), |_, result| result.map(|_| ())).await.unwrap();
        now += 1_000;
    }
    for id in &ids {
        assert_eq!(sink.physical_rows(id).await.unwrap(), 1);
    }
}

#[tokio::test]
async fn cold_recovery_restores_only_unpublished_work_and_keeps_historical_source_receipts() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(
        ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&root.path().join("recovery")),
            contract(),
        )
        .await
        .unwrap(),
    );
    let owner = store.acquire().await.unwrap();
    let first = prepared(root.path(), 1);
    let range = stage_and_commit(&*store, &owner, None, &first).await.unwrap();
    let second = prepared(root.path(), 2);
    stage_and_commit(&*store, &owner, Some(&range.manifest().range_id), &second).await.unwrap();
    let sink = FileTelemetrySink::create(&root.path().join("warehouse"), contract(), store.clone()).unwrap();
    use crate::collector::delivery::sink::*;
    assert!(read_publication(&sink, &range).await.is_err());
    let attempt = DeliveryAttempt::new(1).unwrap();
    dispatch_range(&sink, &range, &attempt).await.unwrap();
    let verified = verify(&sink, &range, VerificationBudget::default()).await.unwrap();
    sink.publish(&verified, &attempt).await.unwrap();
    let publication = read_publication(&sink, &range).await.unwrap();
    store.retire(&owner, &publication).await.unwrap();
    drop(owner);
    let store = ObjectRecoveryStore::open(
        NativeRecovery::fixture(),
        FileObjects::at(&root.path().join("recovery")),
        contract(),
    )
    .await
    .unwrap();
    let page = store.pending_ranges(None, 128, RecoveryOrder::OldestFirst).await.unwrap();
    assert_eq!(page.range_ids, [second.manifest().range_id.clone()]);
    assert!(page.next_cursor.is_none());
    assert_eq!(store.committed_ranges().await.unwrap().len(), 2);
    assert!(store.captured_range(&range.manifest().source.captured_range().unwrap()).await.unwrap().is_some());
}
