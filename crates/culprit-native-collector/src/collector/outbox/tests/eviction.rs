use super::*;
use crate::collector::delivery::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects};
use crate::collector::delivery::recovery::*;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::mutations::Fence;
use culprit_evidence::delivery::recovery::*;
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::{DeliveryProblem, OutboxProblem},
    plan::digest,
};
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, CollectionSubject, OutboxCaptureState, OutboxLimits,
    SourcePartition, SourceShutdown, SourceWorkState, TelemetryStream,
};

pub(in crate::collector::outbox) async fn remote_box(root: &Path) -> (ObjectRecoveryStore, Fence, Contract, Outbox) {
    let contract = Contract::new("pipeline".into(), "shard-0".into(), "file:test".into(), digest(b"schema")).unwrap();
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&root.join("recovery")),
        contract.clone(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &root.join("outbox"),
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    outbox.begin_remote_epoch(&owner, 0).await.unwrap();
    (store, owner, contract, outbox)
}

#[tokio::test]
async fn failure_after_unlink_resumes_from_durable_intent_without_clearing_source_debt() {
    let root = tempfile::TempDir::new().unwrap();
    let (store, owner, contract, mut outbox) = remote_box(root.path()).await;
    let manifest = complete(&mut outbox).await;
    let delivery = outbox.delivery();
    let prepared = delivery.prepare(&manifest.capture.observation_id, contract, vec![]).await.unwrap();
    let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    journal_fault(
        &outbox,
        "CREATE TRIGGER fail_evict BEFORE DELETE ON captures BEGIN SELECT RAISE(FAIL,'test-stop'); END",
    )
    .await;
    assert_eq!(kind(&delivery.evict(&committed).await.err().unwrap()), OutboxProblem::Storage);
    let status = outbox.status(50, None).await.unwrap();
    assert_eq!(status.entries[0].state, OutboxCaptureState::Evicting);
    assert_eq!(status.entries[0].source_work, SourceWorkState::Quiescent);
    assert!(!root.path().join("outbox/captures").join(&manifest.capture.observation_id).exists());
    journal_fault(&outbox, "DROP TRIGGER fail_evict").await;
    drop(delivery);
    let path = root.path().join("outbox");
    let answer = why_no_result(&path, &mut outbox, &manifest.capture.observation_id).await;
    assert!(answer.contains("Use the one in the archive"), "{answer}");
    let inspected = Outbox::inspect_manifest(&path, &manifest.capture.observation_id).await.unwrap_err();
    assert_eq!((kind(&inspected), inspected.message), (OutboxProblem::NoResult, answer));
    drop(outbox);
    let mut outbox =
        Outbox::open(crate::collector::capture::test_capture_admission(), &root.path().join("outbox")).unwrap();
    outbox.recover().await.unwrap();
    assert_eq!(outbox.status(50, None).await.unwrap().captures, 0);
    assert_eq!(store.load(&committed.manifest().range_id).await.unwrap(), *committed.manifest());
}

#[tokio::test]
async fn wrong_recovery_store_and_unconfirmed_work_never_authorize_deletion() {
    let root = tempfile::TempDir::new().unwrap();
    let (store, owner, contract, mut outbox) = remote_box(root.path()).await;
    let manifest = complete(&mut outbox).await;
    let delivery = outbox.delivery();
    let prepared = delivery.prepare(&manifest.capture.observation_id, contract.clone(), vec![]).await.unwrap();
    let other =
        ObjectRecoveryStore::create(NativeRecovery::fixture(), FileObjects::at(&root.path().join("other")), contract)
            .await
            .unwrap();
    let other_owner = other.acquire().await.unwrap();
    let foreign = stage_and_commit(&other, &other_owner, None, &prepared).await.unwrap();
    assert_eq!(
        delivery.evict(&foreign).await.err().unwrap().detail,
        Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::DestinationChanged))
    );
    let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    journal_fault(&outbox, r#"UPDATE captures SET source_work='"unconfirmed"'"#).await;
    assert_eq!(kind(&delivery.evict(&committed).await.err().unwrap()), OutboxProblem::SourceUnconfirmed);
    assert!(root.path().join("outbox/captures").join(&manifest.capture.observation_id).exists());
    assert_eq!(outbox.status(50, None).await.unwrap().source_debts, 1);
}

async fn empty_activity(outbox: &mut Outbox, at: &str) -> CollectionManifest {
    activity(outbox, at, None).await
}
pub(super) async fn activity(
    outbox: &mut Outbox,
    at: &str,
    observation: Option<ActivityObservation>,
) -> CollectionManifest {
    activity_in_partition(outbox, at, observation, SourcePartition::Target).await
}
pub(super) async fn activity_in_partition(
    outbox: &mut Outbox,
    at: &str,
    seen: impl IntoIterator<Item = ActivityObservation>,
    partition: SourcePartition,
) -> CollectionManifest {
    capture_activity(outbox, at, seen, partition, None).await
}

pub(super) async fn capture_activity(
    outbox: &mut Outbox,
    at: &str,
    seen: impl IntoIterator<Item = ActivityObservation>,
    partition: SourcePartition,
    binding: Option<crate::collector::outbox::CaptureRoute<'_>>,
) -> CollectionManifest {
    let rows: Vec<_> = seen.into_iter().map(TelemetryRecord::from).collect();
    let native_rows = u32::try_from(rows.len()).unwrap();
    let epoch = match &partition {
        SourcePartition::Target => Some("native-activity-epoch".into()),
        SourcePartition::InstanceLocal { epoch, .. } => epoch.clone(),
    };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: Default::default(),
    };
    let mut lease = match binding {
        Some(route) => outbox.reserve_saved("fixture", &request, route).await.unwrap(),
        None => outbox.reserve("fixture", &request).await.unwrap(),
    };
    let mut source = source();
    source.partition = partition;
    source.source = "live_requests".into();
    source.observation = SourceObservation::plain_activity(ActivitySnapshotDescription {
        database_writable: None,
        population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
        epoch,
        observed_from: at.into(),
        observed_until: at.into(),
        at: at.into(),
        scope: culprit_model::MeasurementScope::Database,
        native_rows,
        counted: Default::default(),
        observations: native_rows,
        coverage: StateSourceCoverage::collected("live_requests".into(), native_rows),
    });
    let mut files = crate::collector::record_verification::create_bound(
        crate::collector::capture::test_capture_admission(),
        lease.directory(),
        request,
        lease.identity().clone(),
        None,
        lease.binding_seal(),
    )
    .unwrap();
    lease.source_started().await.unwrap();
    files.describe(source).unwrap();
    if !rows.is_empty() {
        files.begin_page(0).unwrap();
        assert!(files.write_page(0, &rows).unwrap().is_none());
    }
    files.seal(0).unwrap();
    files.confirm_source(SourceCompletion::Verified).unwrap();
    lease.source_closed(SourceShutdown::Quiescent).await.unwrap();
    let manifest = files.finish(0).unwrap();
    lease.finish().await.unwrap();
    manifest
}

#[tokio::test]
async fn a_pinned_baseline_retires_after_its_successor_even_with_a_continuous_archive_queue() {
    retire_a_released_baseline(false).await;
}

#[tokio::test]
async fn a_capture_that_the_archive_lost_stays_for_an_operator_and_the_next_ones_leave() {
    retire_a_released_baseline(true).await;
}

/// Its diagnosis held the baseline until the archive had that too.
async fn retire_a_released_baseline(lost: bool) {
    use crate::collector::delivery::{
        file_sink::FileTelemetrySink,
        journal::DeliveryJournal,
        worker::{DeliveryJournals, DeliveryWorker},
    };
    use culprit_protocol::ArchiveOutbox;

    let root = tempfile::TempDir::new().unwrap();
    let (store, owner, contract, mut outbox) = remote_box(root.path()).await;
    let first = empty_activity(&mut outbox, "2020-01-01T06:00:00Z").await;
    let delivery = outbox.delivery();
    let prepared = delivery.prepare(&first.capture.observation_id, contract.clone(), vec![]).await.unwrap();
    let native = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    assert!(!delivery.evict(&native).await.unwrap());
    delivery.mark_archived(&native).await.unwrap();
    assert!(delivery.next_eviction(1).await.unwrap().is_empty());
    let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    let derived = outbox
        .commit_diagnostics(input.clone(), super::restored_diagnostics::pending_update(&input, "initial"))
        .await
        .unwrap();
    let prepared = delivery.prepare(&derived.observation_id, contract.clone(), vec![]).await.unwrap();
    let checkpoint = stage_and_commit(&store, &owner, Some(&native.manifest().range_id), &prepared).await.unwrap();
    assert!(!delivery.evict(&checkpoint).await.unwrap());
    delivery.mark_archived(&checkpoint).await.unwrap();
    let candidate = delivery.next_eviction(1).await.unwrap().remove(0);
    assert_eq!(candidate.observation_id, first.capture.observation_id);
    assert_eq!(candidate.manifest_sha256, native.manifest_digest());

    // One more than the archive takes at once.
    let mut waiting = Vec::new();
    for _ in 0..9 {
        waiting.push(complete(&mut outbox).await.capture.observation_id);
    }
    assert_eq!(delivery.next_archive(8).await.unwrap(), waiting[..8]);
    let store = std::sync::Arc::new(store);
    let sink = FileTelemetrySink::create(&root.path().join("warehouse"), contract.clone(), store.clone()).unwrap();
    let mut archive = DeliveryJournal::create(&root.path().join("archive"), contract.clone()).unwrap();
    let mut analytical = DeliveryJournal::create(&root.path().join("analytical"), contract.clone()).unwrap();
    let mut worker = DeliveryWorker::new(
        outbox.delivery(),
        DeliveryJournals { archive: &mut archive, analytical: &mut analytical },
        &*store,
        &sink,
        owner.clone(),
        contract,
        Default::default(),
    )
    .unwrap();
    let cancellation = tokio_util::sync::CancellationToken::new();
    if !lost {
        worker.work_once(0, &cancellation, |_, result| result.map(|_| ())).await.unwrap();
        assert_eq!(delivery.eviction_candidate(&first.capture.observation_id).await.unwrap(), None);
        assert_eq!(delivery.next_archive(8).await.unwrap(), waiting[8..]);
        assert_eq!(outbox.status(50, None).await.unwrap().captures, 1);
        return;
    }
    let manifest = format!("recovery/manifests/{}.json", native.manifest_digest());
    std::fs::remove_file(root.path().join(manifest)).unwrap();
    for _ in 0..20 {
        // The delivery to the warehouse can't read the lost range either.
        worker.work_once(0, &cancellation, |_, _| Ok(())).await.unwrap();
    }
    let left = outbox.status(50, None).await.unwrap().entries;
    let left = left.iter().map(|entry| (&entry.capture.observation_id, entry.state)).collect::<Vec<_>>();
    assert_eq!(left, [(&first.capture.observation_id, OutboxCaptureState::Quarantined)]);
    let told = delivery.take_quarantined();
    let told = told.iter().map(|capture| (&capture.observation_id, capture.rule.clone())).collect::<Vec<_>>();
    assert_eq!(
        told,
        [(&first.capture.observation_id, culprit_collector::quarantine::only_copy())],
        "once, although it stays"
    );
}

/// The delivery is often the first that opens a capture again, so it's also the first that misses one.
#[tokio::test]
async fn a_capture_that_the_delivery_finds_gone_is_named_once_with_its_connection() {
    let root = tempfile::tempdir().unwrap();
    let (_store, _owner, contract, mut outbox) = remote_box(root.path()).await;
    let lost = complete(&mut outbox).await.capture.observation_id;
    std::fs::remove_dir_all(root.path().join("outbox/captures").join(&lost)).unwrap();
    let delivery = outbox.delivery();
    for told in [1, 0] {
        assert!(delivery.prepare(&lost, contract.clone(), vec![]).await.is_err());
        let named = delivery.take_quarantined();
        assert_eq!(named.len(), told, "whoever finds it says so once");
        for capture in named {
            assert_eq!((&capture.observation_id, capture.connection.as_str()), (&lost, "fixture"));
            assert_eq!(capture.rule.unwrap().to_string(), "outbox.artifacts.directory_metadata");
        }
    }
    assert_eq!(outbox.status(1, None).await.unwrap().entries[0].state, OutboxCaptureState::Quarantined);
}

#[tokio::test]
async fn archived_baseline_markers_survive_restart_and_do_not_rearchive_the_protected_head() {
    let root = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut outbox) = remote_box(root.path()).await;
    let first = empty_activity(&mut outbox, "2020-01-01T06:00:00Z").await;
    let id = &first.capture.observation_id;
    let delivery = outbox.delivery();
    let prepared = delivery.prepare(id, contract, vec![]).await.unwrap();
    let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    assert_eq!(delivery.next_archive(8).await.unwrap(), std::slice::from_ref(id));
    delivery.mark_archived(&committed).await.unwrap();
    assert!(delivery.next_archive(1).await.unwrap().is_empty());
    assert_eq!(outbox.status(50, None).await.unwrap().captures, 1, "latest complete baseline stays local");
    drop(delivery);
    drop(outbox);
    let mut outbox =
        Outbox::open(crate::collector::capture::test_capture_admission(), &root.path().join("outbox")).unwrap();
    outbox.recover().await.unwrap();
    let delivery = outbox.delivery();
    assert!(delivery.next_archive(1).await.unwrap().is_empty());
    assert_eq!(delivery.archive_range(id).await.unwrap().as_deref(), Some(committed.manifest().range_id.as_str()));
    delivery.mark_archived(&committed).await.unwrap();
    drop(owner);
    let owner = store.acquire().await.unwrap();
    outbox.begin_remote_epoch(&owner, 1).await.unwrap();
    let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    let derived = outbox
        .commit_diagnostics(input.clone(), super::restored_diagnostics::pending_update(&input, "initial"))
        .await
        .unwrap();
    let prepared =
        delivery.prepare(&derived.observation_id, committed.manifest().contract.clone(), vec![]).await.unwrap();
    let checkpoint = stage_and_commit(&store, &owner, Some(&committed.manifest().range_id), &prepared).await.unwrap();
    delivery.mark_archived(&checkpoint).await.unwrap();
    assert!(delivery.evict(&committed).await.unwrap());
    assert_eq!(outbox.status(50, None).await.unwrap().captures, 0);
}

#[tokio::test]
async fn an_archive_handoff_interrupted_after_the_marker_keeps_its_commit_and_finishes_eviction_on_recovery() {
    let root = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut outbox) = remote_box(root.path()).await;
    let first = complete(&mut outbox).await;
    let delivery = outbox.delivery();
    let prepared = delivery.prepare(&first.capture.observation_id, contract, vec![]).await.unwrap();
    let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    journal_fault(
        &outbox,
        "CREATE TRIGGER fail_archive_evict BEFORE DELETE ON captures BEGIN SELECT RAISE(FAIL,'test-stop'); END",
    )
    .await;
    assert!(delivery.mark_archived(&committed).await.is_err());
    assert_eq!(
        delivery.archive_range(&first.capture.observation_id).await.unwrap().as_deref(),
        Some(committed.manifest().range_id.as_str())
    );
    assert_eq!(outbox.status(50, None).await.unwrap().entries[0].state, OutboxCaptureState::Evicting);
    journal_fault(&outbox, "DROP TRIGGER fail_archive_evict").await;
    drop(delivery);
    drop(outbox);
    let mut outbox =
        Outbox::open(crate::collector::capture::test_capture_admission(), &root.path().join("outbox")).unwrap();
    outbox.recover().await.unwrap();
    assert_eq!(outbox.status(50, None).await.unwrap().captures, 0);
    let committed = reopen(&store, &committed.manifest().range_id).await.unwrap();
    outbox.delivery().mark_archived(&committed).await.unwrap();
    assert_eq!(store.committed_ranges().await.unwrap(), [prepared.manifest().clone()]);
}

#[tokio::test]
async fn one_archive_acknowledgement_reuses_its_canonical_audit_before_durable_eviction() {
    let root = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut outbox) = remote_box(root.path()).await;
    let manifest = complete(&mut outbox).await;
    let prepared = outbox.delivery().prepare(&manifest.capture.observation_id, contract, vec![]).await.unwrap();
    let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    let count = outbox
        .files
        .run(|| {
            let committed = committed.clone();
            move |files| {
                // Count inside this one synchronous owner call; other tests and worker threads are independent.
                let before = artifacts::validation_count();
                files.mark_archived(&committed)?;
                Ok(artifacts::validation_count() - before)
            }
        })
        .await
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(outbox.status(50, None).await.unwrap().captures, 0);
    assert!(!root.path().join("outbox/captures").join(&manifest.capture.observation_id).exists());
    assert_eq!(store.load(&committed.manifest().range_id).await.unwrap(), *committed.manifest());
}

#[tokio::test]
async fn archive_acknowledgement_and_independent_eviction_both_refuse_changed_canonical_bodies() {
    for acknowledgement in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let (store, owner, contract, mut outbox) = remote_box(root.path()).await;
        let manifest = complete(&mut outbox).await;
        let delivery = outbox.delivery();
        let prepared = delivery.prepare(&manifest.capture.observation_id, contract, vec![]).await.unwrap();
        let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
        let directory = root.path().join("outbox/captures").join(&manifest.capture.observation_id);
        let path = directory.join(TelemetryStream::QueryRuntime.file_name());
        let original = std::fs::read_to_string(&path).unwrap();
        let changed = original.replace("9007199254740993", "9007199254740994");
        assert_ne!(changed, original);
        assert_eq!(changed.len(), original.len());
        std::fs::write(path, changed).unwrap();
        let error = if acknowledgement {
            delivery.mark_archived(&committed).await.unwrap_err()
        } else {
            delivery.evict(&committed).await.unwrap_err()
        };
        assert_eq!(kind(&error), OutboxProblem::Integrity, "archive acknowledgement={acknowledgement}");
        assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("outbox.record_file.file.matches_descriptor"));
        assert!(directory.exists());
        assert!(delivery.archive_range(&manifest.capture.observation_id).await.unwrap().is_none());
        let status = outbox.status(50, None).await.unwrap();
        assert_eq!(status.captures, 1);
        assert_eq!(status.entries[0].state, OutboxCaptureState::Quarantined);
        assert_eq!(store.load(&committed.manifest().range_id).await.unwrap(), *committed.manifest());
    }
}
