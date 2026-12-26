//! A failed read gives its slot back once its record is archived, and the archive keeps all of what it read.

use super::*;
use crate::collector::delivery::object_store::ObjectRecoveryStore;
use crate::collector::delivery::recovery::*;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::mutations::Fence;
use culprit_evidence::delivery::range::{MAX_CAPTURE_FILES, PartialFile};
use culprit_evidence::delivery::recovery::{PayloadObject, RecoveryRead as _};
use culprit_protocol::{ArchiveOutbox as _, QuarantinedCapture, connection_control::AttemptPurpose};
use tokio::io::AsyncReadExt;

struct Archive {
    root: tempfile::TempDir,
    store: ObjectRecoveryStore,
    fence: Fence,
    contract: Contract,
    head: Option<String>,
}

impl Archive {
    async fn new() -> (Self, Outbox) {
        let root = tempfile::tempdir().unwrap();
        let (store, fence, contract, outbox) = super::super::super::tests::eviction::remote_box(root.path()).await;
        (Self { root, store, fence, contract, head: None }, outbox)
    }
    fn outbox(&self) -> std::path::PathBuf {
        self.root.path().join("outbox")
    }
    /// One archive turn, without the retirement that follows it.
    async fn upload(&mut self, outbox: &Outbox) -> Option<CommittedRange<culprit_core::evidence::NativeRange>> {
        let id = outbox.delivery().next_archive(1).await.unwrap().pop()?;
        let prepared = outbox.delivery().prepare(&id, self.contract.clone(), vec![]).await.unwrap();
        let committed = stage_and_commit(&self.store, &self.fence, self.head.as_deref(), &prepared).await.unwrap();
        self.head = Some(committed.manifest().range_id.clone());
        Some(committed)
    }
    async fn turn(&mut self, outbox: &Outbox) -> Option<CommittedRange<culprit_core::evidence::NativeRange>> {
        let committed = self.upload(outbox).await?;
        outbox.delivery().mark_archived(&committed).await.unwrap();
        Some(committed)
    }
    /// A restart. The new process owns the archive before it collects or uploads.
    async fn reopen(&mut self, outbox: Outbox) -> Outbox {
        drop(outbox);
        let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &self.outbox()).unwrap();
        outbox.recover().await.unwrap();
        self.fence = self.store.acquire().await.unwrap();
        let high = self.store.diagnostic_heads(None, 1).await.unwrap().high_sequence;
        outbox.begin_remote_epoch(&self.fence, high).await.unwrap();
        outbox
    }
    async fn read(&self, object: &PayloadObject) -> Vec<u8> {
        let mut bytes = vec![];
        self.store.open_object(object).await.unwrap().read_to_end(&mut bytes).await.unwrap();
        bytes
    }
}

/// What the capture's own directory holds, as the archive must give it back.
fn left_behind(directory: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    for entry in fs::read_dir(directory).into_iter().flatten() {
        let path = entry.unwrap().path();
        let bytes = fs::read(&path).unwrap();
        if !bytes.is_empty() {
            files.insert(path.file_name().unwrap().to_str().unwrap().to_owned(), bytes);
        }
    }
    files
}

#[tokio::test]
async fn more_failed_reads_than_the_queue_has_slots_leave_with_their_records_across_a_restart() {
    const READS: usize = 270;
    let (mut archive, mut outbox) = Archive::new().await;
    let limits = OutboxLimits { max_captures: 12, ..Default::default() };
    let encoded = serde_json::to_string(&limits).unwrap();
    let shrink = move |files: &mut Files| {
        files.journal.test_conn().execute("UPDATE metadata SET limits_json=?1", [encoded]).map_err(|_| storage())
    };
    outbox.files.run(|| shrink).await.unwrap();
    outbox = archive.reopen(outbox).await;

    let mut expected = std::collections::BTreeMap::new();
    let mut archived = std::collections::BTreeMap::new();
    for index in 0..READS {
        let case = match index % 3 {
            0 => Case::FactoryFailure,
            1 => Case::ConnectionFailure,
            _ => Case::Partial,
        };
        let rows = case == Case::Partial;
        let (original, _) = attempt(&mut outbox, case).await;
        let files = left_behind(&archive.outbox().join("captures").join(&original.observation_id));
        assert_eq!(files.keys().any(|name| name != "manifest.json"), rows, "{files:?}");
        expected.insert(original.observation_id, files);
        // A few records are still owed when the process stops.
        if index == READS / 2 {
            outbox = archive.reopen(outbox).await;
        }
        if index % 3 == 2 {
            while let Some(committed) = archive.turn(&outbox).await {
                let partial = committed.manifest().partial.clone().unwrap();
                archived.insert(partial.observation_id.clone(), committed.manifest().range_id.clone());
            }
            assert_eq!(outbox.status(1, None).await.unwrap().captures, 0);
        }
    }

    assert_eq!(archived.len(), READS);
    for (id, files) in &expected {
        let manifest = archive.store.load(&archived[id]).await.unwrap();
        let mut kept = std::collections::BTreeMap::new();
        for file in &manifest.partial.as_ref().unwrap().files {
            kept.insert(file.name.clone(), archive.read(&PayloadObject::from(file)).await);
        }
        assert_eq!(&kept, files);
        let row: ExportedRecord = serde_json::from_slice(&archive.read(&(&manifest.batches[0]).into()).await).unwrap();
        let TelemetryRecord::CollectorConnection(row) = row.record else { panic!("the record of the attempt") };
        assert_eq!((&row.original.capture.observation_id, row.purpose), (id, AttemptPurpose::Baseline));
    }
    assert!(left_behind(&archive.outbox().join("captures")).is_empty());
}

#[tokio::test]
async fn a_partial_read_keeps_its_slot_and_files_until_the_archive_has_confirmed_them() {
    let (mut archive, mut outbox) = Archive::new().await;
    let (original, _) = attempt(&mut outbox, Case::Partial).await;
    let directory = archive.outbox().join("captures").join(&original.observation_id);
    let files = left_behind(&directory);
    let mut committed = None;
    for uploaded in [false, true] {
        if uploaded {
            committed = archive.upload(&outbox).await;
        }
        outbox = archive.reopen(outbox).await;
        assert!(outbox.delivery().next_eviction(1).await.unwrap().is_empty());
        assert_eq!(left_behind(&directory), files, "uploaded: {uploaded}");
        let status = outbox.status(10, None).await.unwrap();
        assert!(status.entries.iter().any(|entry| entry.capture == original), "uploaded: {uploaded}");
    }
    let committed = committed.unwrap();
    // What a reader of the archive gets: the record, and none of the rows that arrived before the failure.
    let budget = PositionBudget { bytes: u64::MAX, rows: usize::MAX };
    let rows: Vec<(u32, ExportedRecord)> =
        read_positions(&archive.store, committed.manifest(), None, budget, |_| true, |_| ()).await.unwrap();
    assert!(matches!(&rows[..], [(0, row)] if matches!(row.record, TelemetryRecord::CollectorConnection(_))));
    assert!(committed.manifest().partial.as_ref().unwrap().files.iter().any(|file| file.name.contains(".ndjson")));

    outbox.delivery().mark_archived(&committed).await.unwrap();
    assert!(!directory.exists());
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 0);
}

#[tokio::test]
async fn an_unconfirmed_read_keeps_its_slot_until_an_operator_confirms_that_it_stopped() {
    let (mut archive, mut outbox) = Archive::new().await;
    let (original, _) = attempt(&mut outbox, Case::Unconfirmed).await;
    archive.turn(&outbox).await.unwrap();
    assert!(outbox.delivery().next_eviction(1).await.unwrap().is_empty());
    let status = outbox.status(10, None).await.unwrap();
    assert_eq!((status.captures, status.source_debts), (1, 1));
    assert_eq!(status.entries[0].capture, original);
    assert_eq!(
        outbox.discard_incomplete(&original.observation_id).await.unwrap_err().detail,
        Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::SourceUnconfirmed))
    );
    outbox.settle_source(&original.observation_id).await.unwrap();
    assert!(outbox.delivery().next_eviction(1).await.unwrap().is_empty());
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 0);
}

#[tokio::test]
async fn a_failed_read_that_is_still_referred_to_leaves_on_the_turn_after_its_release() {
    let (mut archive, mut outbox) = Archive::new().await;
    let original = failed_for(&mut outbox, AttemptPurpose::Investigation).await;
    archive.turn(&outbox).await.unwrap();
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 1, "its investigation has not read it yet");
    let mut freed = outbox.room_freed();
    outbox.release_attempt(&original).await.unwrap();
    assert!(outbox.delivery().next_eviction(1).await.unwrap().is_empty());
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 0);
    assert!(freed.has_changed().unwrap());
    freed.mark_unchanged();

    // The investigation ended with its process, so nobody is left to release this one.
    failed_for(&mut outbox, AttemptPurpose::Investigation).await;
    outbox = archive.reopen(outbox).await;
    archive.turn(&outbox).await.unwrap();
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 0);
}

#[tokio::test]
async fn a_failed_read_that_its_incident_does_not_know_stays_until_its_source_is_settled() {
    let (mut archive, mut outbox) = Archive::new().await;
    let original = failed_for(&mut outbox, AttemptPurpose::Investigation).await;
    archive.turn(&outbox).await.unwrap();
    assert!(outbox.doubt_attempt(&original).await.unwrap());
    assert!(outbox.delivery().next_eviction(1).await.unwrap().is_empty());
    let status = outbox.status(10, None).await.unwrap();
    assert_eq!((status.captures, status.unconfirmed_sources), (1, 1));
    outbox.settle_source(&original.observation_id).await.unwrap();
    assert!(outbox.delivery().next_eviction(1).await.unwrap().is_empty());
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 0);

    let mut lease = reserve_for(&mut outbox, AttemptPurpose::Investigation).await;
    let finished = lease.identity().clone();
    super::super::super::tests::sealed(&mut lease).await;
    lease.finish_observed(CollectorCaptureOutcome::Returned, 1.0).await.unwrap();
    assert!(!outbox.doubt_attempt(&finished).await.unwrap());
    let status = outbox.status(10, None).await.unwrap();
    assert_eq!((status.captures, status.unconfirmed_sources), (1, 0), "a sealed capture has ended");
}

#[tokio::test]
async fn a_capture_that_its_provider_mixed_up_is_put_aside_until_its_source_is_settled() {
    for has_finished in [true, false] {
        let (_archive, mut outbox) = Archive::new().await;
        let capture = if has_finished {
            let mut lease = reserve_for(&mut outbox, AttemptPurpose::Investigation).await;
            let capture = lease.identity().clone();
            super::super::super::tests::sealed(&mut lease).await;
            lease.finish_observed(CollectorCaptureOutcome::Returned, 1.0).await.unwrap();
            capture
        } else {
            failed_for(&mut outbox, AttemptPurpose::Investigation).await
        };
        let held = async |outbox: &Outbox| {
            let held = outbox.status(10, None).await.unwrap().held();
            (held.unconfirmed, held.quarantined)
        };
        let unknown = CaptureIdentity { observation_id: "f".repeat(32), ..capture.clone() };
        let older = CaptureIdentity { revision: None, ..capture.clone() };
        for (connection, other) in
            [("another-route", &capture), ("configured-route", &unknown), ("configured-route", &older)]
        {
            assert!(!outbox.distrust_attempt(connection, other, None).await.unwrap());
            assert_eq!(held(&outbox).await, (0, 0), "a capture that isn't its own stays as it is");
        }
        assert!(outbox.distrust_attempt("configured-route", &capture, None).await.unwrap());
        assert!(!outbox.distrust_attempt("configured-route", &capture, None).await.unwrap(), "it is set aside already");
        assert_eq!(held(&outbox).await, (1, 1));
        let (observation_id, connection) = (capture.observation_id.clone(), "configured-route".into());
        let named = QuarantinedCapture { observation_id, connection, rule: None };
        assert_eq!(outbox.delivery().take_quarantined(), [named]);
        outbox.settle_source(&capture.observation_id).await.unwrap();
        assert_eq!(held(&outbox).await, (0, 1), "an operator decides about the capture");
    }
}

#[tokio::test]
async fn only_a_failure_is_recorded_for_a_read_that_is_no_baseline() {
    let (mut archive, mut outbox) = Archive::new().await;
    for purpose in [AttemptPurpose::Investigation, AttemptPurpose::FileFeed] {
        let mut lease = reserve_for(&mut outbox, purpose).await;
        super::super::super::tests::sealed(&mut lease).await;
        lease.finish_observed(CollectorCaptureOutcome::Returned, 1.0).await.unwrap();
    }
    let status = outbox.status(10, None).await.unwrap();
    assert_eq!((status.captures, status.connection_controls_pending), (2, 0));
    failed_for(&mut outbox, AttemptPurpose::FileFeed).await;
    let mut recorded = vec![];
    for _ in 0..3 {
        let committed = archive.turn(&outbox).await.unwrap();
        for batch in &committed.manifest().batches {
            let bytes = archive.read(&batch.into()).await;
            let rows = serde_json::Deserializer::from_slice(&bytes).into_iter::<ExportedRecord>();
            recorded.extend(rows.filter_map(|row| match row.unwrap().record {
                TelemetryRecord::CollectorConnection(row) => Some(row.purpose),
                _ => None,
            }));
        }
    }
    assert_eq!(recorded, [AttemptPurpose::FileFeed]);
    assert!(archive.turn(&outbox).await.is_none());
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 0);
}

#[tokio::test]
async fn an_operator_can_discard_a_failed_read_unless_its_record_is_being_archived() {
    let (mut archive, mut outbox) = Archive::new().await;
    let (owed, _) = attempt(&mut outbox, Case::Partial).await;
    outbox.discard_incomplete(&owed.observation_id).await.unwrap();
    let status = outbox.status(10, None).await.unwrap();
    assert_eq!((status.captures, status.connection_controls_pending), (0, 0));

    let (recorded, _) = attempt(&mut outbox, Case::Partial).await;
    let committed = archive.upload(&outbox).await.unwrap();
    assert!(outbox.discard_incomplete(&recorded.observation_id).await.is_err());
    outbox.delivery().mark_archived(&committed).await.unwrap();
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 0);
}

pub(super) async fn reserve_for(
    outbox: &mut Outbox,
    purpose: AttemptPurpose,
) -> crate::collector::outbox::CaptureLease<'_> {
    let route = crate::collector::analytical::test_support::fixture_capture_route("fixture");
    let (request, revision) = (original_request(), digest(b"exact-route"));
    outbox
        .reserve_saved_connection("configured-route", &request, route, &revision, engine_ids::MSSQL, purpose)
        .await
        .unwrap()
}

async fn failed_for(outbox: &mut Outbox, purpose: AttemptPurpose) -> CaptureIdentity {
    let lease = reserve_for(outbox, purpose).await;
    let identity = lease.identity().clone();
    let outcome = CollectorCaptureOutcome::Failed { code: culprit_model::ErrorCode::PermissionDenied };
    lease.finish_observed(outcome, 1.0).await.unwrap();
    identity
}

/// The largest capture budget is a whole range, so the record and the manifest come on top of it.
#[tokio::test]
async fn the_largest_partial_read_still_fits_beside_its_record() {
    let (mut archive, mut outbox) = Archive::new().await;
    attempt(&mut outbox, Case::Partial).await;
    let mut manifest = archive.turn(&outbox).await.unwrap().manifest().clone();
    let file = &mut manifest.partial.as_mut().unwrap().files[0];
    file.bytes = culprit_protocol::CollectionBudget::upper_limits().total_bytes.into();
    manifest.validate().unwrap();
    manifest.partial.as_mut().unwrap().files[0].bytes += 1;
    manifest.validate().unwrap_err();

    // Every name and digest is part of the manifest, so their number has a limit of its own.
    let files = &mut manifest.partial.as_mut().unwrap().files;
    let mut file = files.pop().unwrap();
    files.clear();
    file.bytes = 1;
    let named = |index| PartialFile { name: format!("file-{index}"), ..file.clone() };
    files.extend((0..MAX_CAPTURE_FILES).map(named));
    manifest.validate().unwrap();
    manifest.partial.as_mut().unwrap().files.push(named(MAX_CAPTURE_FILES));
    manifest.validate().unwrap_err();
}
