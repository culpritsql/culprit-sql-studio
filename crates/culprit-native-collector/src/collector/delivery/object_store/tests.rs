use super::super::tests::{contract, prepared, prepared_database, problem};
pub(crate) use super::memory_fixture::MemoryBlobs;
use super::memory_fixture::Pause;
use super::*;
use culprit_collector::delivery::recovery::{is_lost, stage_and_commit};
use culprit_core::telemetry::DIAGNOSTIC_CONTROLLER_VERSION;
use culprit_evidence::delivery::object_store::is_payload_key;
use culprit_evidence::delivery::recovery::*;
use culprit_evidence::delivery::{contract::Contract, coverage::coverage_key, mutations::*, object_store::state::*};
use culprit_model::{error_detail::DeliveryProblem, plan::digest};
use std::{path::Path, sync::Arc};
use tokio::io::AsyncReadExt;

async fn publish(
    directory: &Path,
    store: Arc<ObjectRecoveryStore>,
    range: &culprit_core::evidence::CommittedRange,
) -> super::super::sink::PublishedRange {
    use crate::collector::delivery::{file_sink::FileTelemetrySink, sink::*};
    let sink = FileTelemetrySink::create(&directory.join("warehouse"), contract(), store).unwrap();
    let attempt = DeliveryAttempt::new(1).unwrap();
    dispatch_range(&sink, range, &attempt).await.unwrap();
    let verified = verify(&sink, range, VerificationBudget::default()).await.unwrap();
    sink.publish(&verified, &attempt).await.unwrap();
    read_publication(&sink, range).await.unwrap()
}

#[tokio::test]
async fn publication_retirement_waits_for_the_local_commit_and_preserves_its_new_pending_range() {
    let directory = tempfile::tempdir().unwrap();
    let (blobs, store, fence) = fixture().await;
    let store = Arc::new(store);
    let first = prepared(directory.path(), 1);
    let range = stage_and_commit(&*store, &fence, None, &first).await.unwrap();
    let publication = publish(directory.path(), store.clone(), &range).await;
    let second = prepared(directory.path(), 2);
    let pause = Arc::new(Pause::default());
    *blobs.1.lock().unwrap() = Some(pause.clone());
    let append = stage_and_commit(&*store, &fence, Some(&range.manifest().range_id), &second);
    let acknowledge = async {
        pause.entered.notified().await;
        // The commit is paused inside the conditional write. Ordinary readers
        // can still see the previous head, but retirement must use the new one.
        assert_eq!(store.checkpoint_head().await.unwrap().as_ref(), Some(&range.manifest().range_id));
        let reads = blobs.root_reads();
        let mut retire = std::pin::pin!(store.retire(&fence, &publication));
        tokio::select! {
            biased;
            _ = &mut retire => panic!("retirement raced a local commit"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(blobs.root_reads(), reads);
        pause.release.notify_one();
        retire.await.unwrap();
    };
    let (committed, ()) = tokio::join!(append, acknowledge);
    committed.unwrap();

    let reopened = ObjectRecoveryStore::open(NativeRecovery::fixture(), blobs, contract()).await.unwrap();
    let pending = reopened.pending_ranges(None, 128, RecoveryOrder::OldestFirst).await.unwrap();
    assert_eq!(pending.range_ids, [second.manifest().range_id.clone()]);
    assert_eq!(reopened.committed_ranges().await.unwrap().len(), 2);
}

#[tokio::test]
async fn publication_retirement_is_fenced_atomic_and_recovers_a_lost_acknowledgement_without_erasing_history() {
    let root = tempfile::tempdir().unwrap();
    let blobs = Arc::new(MemoryBlobs::default());
    let store =
        Arc::new(ObjectRecoveryStore::create(NativeRecovery::fixture(), blobs.clone(), contract()).await.unwrap());
    let stale = store.acquire().await.unwrap();
    let first = prepared(root.path(), 1);
    let range = stage_and_commit(&*store, &stale, None, &first).await.unwrap();
    let second = prepared(root.path(), 2);
    stage_and_commit(&*store, &stale, Some(&range.manifest().range_id), &second).await.unwrap();
    let before = store.pending_ranges(None, 1, RecoveryOrder::OldestFirst).await.unwrap();
    assert!(before.next_cursor.is_some());
    let publication = publish(root.path(), store.clone(), &range).await;
    assert_eq!(store.undelivered(), 2);
    let fence = store.acquire().await.unwrap();
    assert_eq!(problem(store.retire(&stale, &publication).await.err().unwrap()), DeliveryProblem::Fenced);
    blobs.fail(ROOT_KEY, false);
    assert_eq!(problem(store.retire(&fence, &publication).await.err().unwrap()), DeliveryProblem::Transport);
    assert_eq!(store.pending_ranges(None, 1, RecoveryOrder::OldestFirst).await.unwrap(), before);
    blobs.fail(ROOT_KEY, true);
    assert_eq!(problem(store.retire(&fence, &publication).await.err().unwrap()), DeliveryProblem::Transport);
    let reopened = ObjectRecoveryStore::open(NativeRecovery::fixture(), blobs, contract()).await.unwrap();
    let pending = reopened.pending_ranges(None, 128, RecoveryOrder::OldestFirst).await.unwrap();
    assert_eq!(pending.range_ids, [second.manifest().range_id.clone()]);
    assert!(pending.next_cursor.is_none());
    let continued =
        reopened.pending_ranges(before.next_cursor.as_deref(), 1, RecoveryOrder::OldestFirst).await.unwrap();
    assert_eq!(continued.range_ids, [second.manifest().range_id.clone()]);
    assert!(continued.next_cursor.is_none());
    reopened.retire(&fence, &publication).await.unwrap();
    assert_eq!(reopened.undelivered(), 1);
    assert_eq!(reopened.committed_ranges().await.unwrap().len(), 2);
    assert_eq!(reopened.load(&range.manifest().range_id).await.unwrap(), *range.manifest());
}

#[tokio::test]
async fn ranges_that_finish_out_of_order_leave_the_list_one_by_one_whatever_a_crash_interrupts() {
    let root = tempfile::tempdir().unwrap();
    let blobs = Arc::new(MemoryBlobs::default());
    let mut store =
        Arc::new(ObjectRecoveryStore::create(NativeRecovery::fixture(), blobs.clone(), contract()).await.unwrap());
    let mut fence = store.acquire().await.unwrap();
    let (mut head, mut ranges) = (None, vec![]);
    for sequence in 1..=3 {
        let range = prepared(root.path(), sequence);
        ranges.push(stage_and_commit(&*store, &fence, head.as_deref(), &range).await.unwrap());
        head = Some(range.manifest().range_id.clone());
    }
    let mut left = ranges.iter().map(|range| range.manifest().range_id.clone()).collect::<Vec<_>>();
    // The warehouse has the second range first. Each time, one crash comes before the root's write and one after it.
    for (at, after_write) in [(1, false), (1, true), (2, false), (2, true), (0, false), (0, true)] {
        let warehouse = tempfile::tempdir().unwrap();
        let publication = publish(warehouse.path(), store.clone(), &ranges[at]).await;
        blobs.fail(ROOT_KEY, after_write);
        store.retire(&fence, &publication).await.err().unwrap();
        if after_write {
            left.retain(|id| id != &ranges[at].manifest().range_id);
        }
        store =
            Arc::new(ObjectRecoveryStore::open(NativeRecovery::fixture(), blobs.clone(), contract()).await.unwrap());
        fence = store.acquire().await.unwrap();
        assert_eq!(store.undelivered(), left.len() as u64);
        for order in [RecoveryOrder::OldestFirst, RecoveryOrder::NewestFirst] {
            let page = store.pending_ranges(None, 128, order).await.unwrap();
            assert!(page.lost.is_empty());
            assert_eq!(page.range_ids.len(), left.len());
            assert!(left.iter().all(|id| page.range_ids.contains(id)), "{at} {after_write}");
        }
    }
    assert!(left.is_empty());
}

#[tokio::test]
async fn committed_capabilities_are_reused_within_one_process_but_not_across_stores_or_restart() {
    use crate::collector::delivery::committed_cache::CommittedRangeCache;
    let root = tempfile::tempdir().unwrap();
    let prepared = prepared(root.path(), 1);
    let (blobs, store, fence) = fixture().await;
    let committed = stage_and_commit(&store, &fence, None, &prepared).await.unwrap();
    let id = &committed.manifest().range_id;
    let sha = committed.manifest_digest();
    let bytes = serde_json::to_vec(committed.manifest()).unwrap().len();
    let key = format!("manifests/{sha}.json");
    let reads = || blobs.0.lock().unwrap().reads.get(&key).copied().unwrap_or(0);
    let before = reads();
    let cache = CommittedRangeCache::default();
    for _ in 0..100 {
        assert_eq!(cache.get(&store, id, sha, bytes).await.unwrap().manifest(), committed.manifest());
    }
    assert_eq!(reads(), before + 1, "receipt pages must not download the immutable native manifest again");
    assert_eq!(
        problem(cache.get(&store, id, &digest(b"different"), bytes).await.err().unwrap()),
        DeliveryProblem::Integrity
    );
    assert_eq!(problem(cache.get(&store, id, sha, bytes + 1).await.err().unwrap()), DeliveryProblem::Integrity);
    assert_eq!(reads(), before + 1, "a conflicting local manifest cannot reuse a capability");
    let (_, empty_store, _) = fixture().await;
    assert!(cache.get(&empty_store, id, sha, bytes).await.is_err(), "capabilities are scoped to the recovery store");
    let restarted = CommittedRangeCache::default();
    restarted.get(&store, id, sha, bytes).await.unwrap();
    assert_eq!(reads(), before + 2, "a new process must ask the authoritative store again");
}
async fn fixture() -> (Arc<MemoryBlobs>, ObjectRecoveryStore, Fence) {
    let blobs = Arc::new(MemoryBlobs::default());
    let store = ObjectRecoveryStore::create(NativeRecovery::fixture(), blobs.clone(), contract()).await.unwrap();
    let fence = store.acquire().await.unwrap();
    (blobs, store, fence)
}
#[tokio::test]
async fn diagnostic_recovery_heads_follow_the_same_root_cas_even_when_index_writes_or_acknowledgements_fail() {
    let root = tempfile::tempdir().unwrap();
    let native = crate::collector::delivery::batch_tests::quiet_activity(root.path());
    let prepared = crate::collector::delivery::batch_tests::empty_diagnostics(root.path(), native.manifest(), 2);
    let (blobs, store, fence) = fixture().await;
    let parent = stage_and_commit(&store, &fence, None, &native).await.unwrap();
    let reference = culprit_evidence::delivery::heads::capture_reference(parent.manifest()).unwrap();
    assert!(store.diagnostic_input_pending(&reference, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap());
    let mut wrong = reference.clone();
    wrong.manifest_sha256 = culprit_model::plan::digest(b"wrong-original-manifest").into();
    assert_eq!(
        failure(store.diagnostic_input_pending(&wrong, DIAGNOSTIC_CONTROLLER_VERSION).await),
        DeliveryProblem::Integrity
    );
    assert_eq!(
        failure(store.diagnostic_input_pending(&reference, DIAGNOSTIC_CONTROLLER_VERSION + 1).await),
        DeliveryProblem::UnsupportedSchema
    );
    let previous = Some(parent.manifest().range_id.as_str());
    blobs.fail(ROOT_KEY, false);
    assert_eq!(failure(stage_and_commit(&store, &fence, previous, &prepared).await), DeliveryProblem::Transport);
    assert!(store.diagnostic_heads(None, 10).await.unwrap().heads.is_empty());
    assert!(store.diagnostic_input_pending(&reference, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap());
    blobs.fail(ROOT_KEY, true);
    assert_eq!(failure(stage_and_commit(&store, &fence, previous, &prepared).await), DeliveryProblem::Transport);
    let heads = store.diagnostic_heads(None, 10).await.unwrap();
    assert_eq!(heads.heads.len(), 1);
    assert_eq!(heads.high_sequence, 2);
    assert_eq!(heads.heads[0].range_id, prepared.manifest().range_id);
    assert_eq!(heads.heads[0].manifest_digest, prepared.manifest().digest().unwrap());
    assert!(
        !store.diagnostic_input_pending(&reference, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        "the root CAS acknowledges exactly this native obligation despite a lost HTTP ack"
    );
    drop(store);
    let reopened = ObjectRecoveryStore::open(NativeRecovery::fixture(), blobs, contract()).await.unwrap();
    assert!(!reopened.diagnostic_input_pending(&reference, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap());
    assert_eq!(reopened.diagnostic_heads(None, 10).await.unwrap().heads, heads.heads);
    assert_eq!(reopened.load(&heads.heads[0].range_id).await.unwrap(), *prepared.manifest());
    assert!(reopened.captured_range(&native.manifest().source.captured_range().unwrap()).await.unwrap().is_none());
}
fn failure<T>(result: Result<T>) -> DeliveryProblem {
    problem(result.err().expect("must fail"))
}

#[tokio::test]
async fn restores_exact_committed_payloads_and_checkpoints_after_local_capture_loss() {
    let temp = tempfile::TempDir::new().unwrap();
    let (blobs, store, fence) = fixture().await;
    let first = prepared(temp.path(), 1);
    let committed = stage_and_commit(&store, &fence, None, &first).await.unwrap();
    let expected = tokio::fs::read(first.batch_path(&first.manifest().batches[0])).await.unwrap();
    let second = prepared(temp.path(), 2);
    stage_and_commit(&store, &fence, Some(&first.manifest().range_id), &second).await.unwrap();
    let again = stage_and_commit(&store, &fence, None, &first).await.unwrap();
    assert_eq!(again.manifest_digest(), committed.manifest_digest());
    drop(first);
    drop(second);
    drop(temp);
    drop(store);
    let restored = ObjectRecoveryStore::open(NativeRecovery::fixture(), blobs, contract()).await.unwrap();
    assert_eq!(restored.checkpoint("db/resource-history").await.unwrap().as_deref(), Some("2"));
    assert_eq!(restored.diagnostic_heads(None, 1).await.unwrap().high_sequence, 2);
    let ranges = restored.committed_ranges().await.unwrap();
    assert_eq!(ranges.len(), 2);
    assert_eq!(ranges[0], *committed.manifest());
    let mut reader = restored.open_object(&PayloadObject::from(&committed.manifest().batches[0])).await.unwrap();
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, expected);
}

#[tokio::test]
async fn an_empty_payload_reads_back_empty_and_the_archive_never_hears_of_it() {
    let temp = tempfile::TempDir::new().unwrap();
    let (blobs, store, fence) = fixture().await;
    let range = crate::collector::delivery::batch_tests::empty_query_history(temp.path());
    let payloads = range.manifest().payloads().collect::<Vec<_>>();
    assert!(payloads.len() > 1 && payloads.iter().all(PayloadObject::is_empty));
    stage_and_commit(&store, &fence, None, &range).await.unwrap();
    for payload in &payloads {
        let mut bytes = Vec::new();
        store.open_object(payload).await.unwrap().read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.is_empty());
    }
    let asked = {
        let memory = blobs.0.lock().unwrap();
        memory.objects.keys().chain(memory.reads.keys()).any(|key| is_payload_key(key))
    };
    assert!(!asked, "its digest says it all");
    let sha256 = digest(b"rows");
    let lied_about = PayloadObject { object: format!("payloads/{sha256}.ndjson"), sha256, bytes: 0 };
    assert_eq!(failure(store.open_object(&lied_about).await), DeliveryProblem::Integrity);
}

#[tokio::test]
async fn stale_owner_wrong_stream_cursor_and_wrong_head_cannot_commit() {
    let temp = tempfile::TempDir::new().unwrap();
    let (_, store, stale) = fixture().await;
    let owner = store.acquire().await.unwrap();
    let first = prepared(temp.path(), 1);
    assert_eq!(failure(stage_and_commit(&store, &stale, None, &first).await), DeliveryProblem::Fenced);
    let second = prepared(temp.path(), 2);
    assert_eq!(failure(stage_and_commit(&store, &owner, None, &second).await), DeliveryProblem::Conflict);
    stage_and_commit(&store, &owner, None, &first).await.unwrap();
    assert_eq!(failure(stage_and_commit(&store, &stale, None, &first).await), DeliveryProblem::Fenced);
    assert_eq!(failure(stage_and_commit(&store, &owner, None, &second).await), DeliveryProblem::Conflict);
    assert_eq!(store.checkpoint("db/resource-history").await.unwrap().as_deref(), Some("1"));
}

#[tokio::test]
async fn orphan_manifest_is_not_a_committed_range() {
    let temp = tempfile::TempDir::new().unwrap();
    let (blobs, store, fence) = fixture().await;
    let first = prepared(temp.path(), 1);
    blobs.fail(ROOT_KEY, false);
    assert_eq!(failure(stage_and_commit(&store, &fence, None, &first).await), DeliveryProblem::Transport);
    assert_eq!(failure(store.load(&first.manifest().range_id).await), DeliveryProblem::NotReady);
    assert!(store.committed_ranges().await.unwrap().is_empty());
    stage_and_commit(&store, &fence, None, &first).await.unwrap();
}

#[tokio::test]
async fn lost_commit_acknowledgement_and_missing_indexes_recover_without_resubmitting_sql() {
    let temp = tempfile::TempDir::new().unwrap();
    let (blobs, store, fence) = fixture().await;
    let first = prepared(temp.path(), 1);
    blobs.fail(ROOT_KEY, true);
    assert_eq!(failure(stage_and_commit(&store, &fence, None, &first).await), DeliveryProblem::Transport);
    assert_eq!(store.load(&first.manifest().range_id).await.unwrap(), *first.manifest());
    assert_eq!(store.committed_ranges().await.unwrap(), vec![first.manifest().clone()]);
    drop(store);
    let store = ObjectRecoveryStore::open(NativeRecovery::fixture(), blobs, contract()).await.unwrap();
    let next_owner = store.acquire().await.unwrap();
    let second = prepared(temp.path(), 2);
    stage_and_commit(&store, &next_owner, Some(&first.manifest().range_id), &second).await.unwrap();
    assert_eq!(store.committed_ranges().await.unwrap().len(), 2);
    assert_eq!(failure(stage_and_commit(&store, &fence, None, &first).await), DeliveryProblem::Fenced);
}

#[tokio::test]
async fn interrupted_index_write_is_repaired_before_a_later_commit() {
    let temp = tempfile::TempDir::new().unwrap();
    let (blobs, store, fence) = fixture().await;
    let first = prepared(temp.path(), 1);
    blobs.fail("commits/00000000000000000001.json", false);
    assert_eq!(failure(stage_and_commit(&store, &fence, None, &first).await), DeliveryProblem::Transport);
    let second = prepared(temp.path(), 2);
    stage_and_commit(&store, &fence, Some(&first.manifest().range_id), &second).await.unwrap();
    assert_eq!(store.committed_ranges().await.unwrap().len(), 2);
}

#[tokio::test]
async fn corrupt_payload_or_manifest_never_authorizes_recovery_or_checkpoint_advance() {
    let temp = tempfile::TempDir::new().unwrap();
    let (blobs, store, fence) = fixture().await;
    let first = prepared(temp.path(), 1);
    let batch = &first.manifest().batches[0];
    store.stage(&PayloadObject::from(batch), &first.batch_path(batch)).await.unwrap();
    blobs.0.lock().unwrap().objects.get_mut(&batch.object).unwrap().bytes[0] ^= 1;
    assert_eq!(failure(stage_and_commit(&store, &fence, None, &first).await), DeliveryProblem::Integrity);
    assert!(store.checkpoint_head().await.unwrap().is_none());
    blobs.0.lock().unwrap().objects.remove(&batch.object);
    stage_and_commit(&store, &fence, None, &first).await.unwrap();
    let key = format!("manifests/{}.json", first.manifest().digest().unwrap());
    blobs.0.lock().unwrap().objects.get_mut(&key).unwrap().bytes[0] ^= 1;
    assert_eq!(failure(store.load(&first.manifest().range_id).await), DeliveryProblem::Integrity);
}

#[tokio::test]
async fn namespace_creation_and_contract_identity_are_explicit() {
    let blobs = Arc::new(MemoryBlobs::default());
    assert_eq!(
        failure(ObjectRecoveryStore::open(NativeRecovery::fixture(), blobs.clone(), contract()).await),
        DeliveryProblem::NotReady
    );
    ObjectRecoveryStore::create(NativeRecovery::fixture(), blobs.clone(), contract()).await.unwrap();
    assert_eq!(
        failure(ObjectRecoveryStore::create(NativeRecovery::fixture(), blobs.clone(), contract()).await),
        DeliveryProblem::Conflict
    );
    let other = Contract::new("other".into(), "shard-0".into(), "file:warehouse".into(), digest(b"schema")).unwrap();
    assert_eq!(
        failure(ObjectRecoveryStore::open(NativeRecovery::fixture(), blobs.clone(), other).await),
        DeliveryProblem::DestinationChanged
    );

    let newer = |bytes: &[u8]| {
        let mut root: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        root["contract"]["export_format"] = (culprit_protocol::EXPORT_FORMAT_VERSION + 1).into();
        serde_json::to_vec(&root).unwrap()
    };
    {
        let mut memory = blobs.0.lock().unwrap();
        let root = memory.objects.get_mut(ROOT_KEY).unwrap();
        root.bytes = newer(&root.bytes);
    }
    let refused = ObjectRecoveryStore::open(NativeRecovery::fixture(), blobs, contract()).await.err().unwrap();
    assert!(!is_lost(&refused), "nobody starts a new history over the archive of a newer version");
    assert_eq!(refused.detail, DeliveryProblem::UnsupportedSchema.error().detail);
}

#[tokio::test]
async fn a_late_commit_from_a_replaced_owner_loses_the_checkpoint_compare_and_swap() {
    let temp = tempfile::TempDir::new().unwrap();
    let (blobs, store, stale) = fixture().await;
    let replacement = ObjectRecoveryStore::open(NativeRecovery::fixture(), blobs.clone(), contract()).await.unwrap();
    let first = prepared(temp.path(), 1);
    let pause = Arc::new(Pause::default());
    *blobs.1.lock().unwrap() = Some(pause.clone());
    let delayed = async { stage_and_commit(&store, &stale, None, &first).await };
    let replace_owner = async {
        pause.entered.notified().await;
        let current = replacement.acquire().await.unwrap();
        pause.release.notify_one();
        current
    };
    let (result, owner) = tokio::join!(delayed, replace_owner);
    assert_eq!(failure(result), DeliveryProblem::Fenced);
    assert!(store.checkpoint_head().await.unwrap().is_none());
    assert_eq!(failure(store.load(&first.manifest().range_id).await), DeliveryProblem::NotReady);
    stage_and_commit(&store, &owner, None, &first).await.unwrap();
}

#[tokio::test]
async fn a_commit_reads_the_root_only_after_a_lost_answer_or_another_writer() {
    let temp = tempfile::TempDir::new().unwrap();
    let (blobs, store, fence) = fixture().await;
    let ranges = [1, 2, 3, 4, 5].map(|sequence| prepared_database(temp.path(), sequence, &format!("db-{sequence}")));
    let id = |range: usize| Some(ranges[range].manifest().range_id.as_str());
    stage_and_commit(&store, &fence, None, &ranges[0]).await.unwrap();
    let before = blobs.root_reads();
    stage_and_commit(&store, &fence, id(0), &ranges[1]).await.unwrap();
    assert_eq!(blobs.root_reads(), before, "the last write says all");

    // The archive has the third range, but nobody heard it.
    blobs.fail(ROOT_KEY, true);
    assert_eq!(failure(stage_and_commit(&store, &fence, id(1), &ranges[2]).await), DeliveryProblem::Transport);
    stage_and_commit(&store, &fence, id(1), &ranges[2]).await.unwrap();

    // Or it heard that the root has changed, which was its own write.
    blobs.repeat_write(ROOT_KEY);
    assert_eq!(failure(stage_and_commit(&store, &fence, id(2), &ranges[3]).await), DeliveryProblem::Conflict);
    stage_and_commit(&store, &fence, id(2), &ranges[3]).await.unwrap();

    let other = ObjectRecoveryStore::open(NativeRecovery::fixture(), blobs, contract()).await.unwrap();
    let owner = other.acquire().await.unwrap();
    assert_eq!(failure(stage_and_commit(&store, &fence, id(3), &ranges[4]).await), DeliveryProblem::Fenced);
    stage_and_commit(&store, &owner, id(3), &ranges[4]).await.unwrap();
    assert_eq!(other.committed_ranges().await.unwrap(), ranges.each_ref().map(|range| range.manifest().clone()));
}

#[tokio::test]
async fn exact_native_range_receipts_survive_interrupted_indexing_without_claiming_current_or_other_database_coverage()
{
    use culprit_protocol::{CapturedRange, TelemetryRange};
    let temp = tempfile::TempDir::new().unwrap();
    let (blobs, store, fence) = fixture().await;
    let first = prepared(temp.path(), 1);
    let range = first.manifest().source.captured_range().unwrap();
    assert!(store.captured_range(&range).await.unwrap().is_none());
    let key = format!("coverage/{}.json", coverage_key(&range).unwrap().unwrap());
    blobs.fail(&key, false);
    assert_eq!(failure(stage_and_commit(&store, &fence, None, &first).await), DeliveryProblem::Transport);
    assert_eq!(store.captured_range(&range).await.unwrap().unwrap(), first.manifest().capture);
    let current = CapturedRange { scope_id: range.scope_id.clone(), range: TelemetryRange::Current };
    assert!(store.captured_range(&current).await.unwrap().is_none());
    let same = CapturedRange {
        scope_id: range.scope_id.clone(),
        range: TelemetryRange::TimeWindow {
            from: "2020-01-01T08:00:00+02:00".into(),
            until: "2020-01-01T08:01:00+02:00".into(),
        },
    };
    assert!(store.captured_range(&same).await.unwrap().is_some());
    let other = CapturedRange { scope_id: digest(b"other database"), range: range.range.clone() };
    assert!(store.captured_range(&other).await.unwrap().is_none());
    let second = prepared(temp.path(), 2);
    stage_and_commit(&store, &fence, Some(&first.manifest().range_id), &second).await.unwrap();
    let forged_key = format!("coverage/{}.json", coverage_key(&other).unwrap().unwrap());
    {
        let mut memory = blobs.0.lock().unwrap();
        let copied = memory.objects.get(&key).unwrap().clone();
        memory.objects.insert(forged_key, copied);
    }
    assert_eq!(failure(store.captured_range(&other).await), DeliveryProblem::Integrity);
}
