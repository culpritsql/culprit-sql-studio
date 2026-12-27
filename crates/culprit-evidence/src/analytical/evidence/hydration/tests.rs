use super::*;
use crate::{
    analytical::{
        evidence::test_support::{captured, committed},
        test_support::{FixtureDomain, FixtureRecovery},
    },
    delivery::{
        range::RangeManifest,
        recovery::{PayloadObject, RecoveryReader},
    },
};
use async_trait::async_trait;
use culprit_model::{CaptureIdentity, Error, error_detail::CollectionStop};

fn gap(batch: &BatchManifest, ordinal: Option<u32>, reason: EvidenceGapReason) -> EvidenceGap {
    EvidenceGap { stream: Some(batch.stream), batch_id: Some(batch.batch_id.clone()), row_ordinal: ordinal, reason }
}

fn first_row(batch: &BatchManifest) -> SelectedBatch<'_> {
    SelectedBatch { batch, ordinals: BTreeSet::from([1]) }
}

#[test]
fn whole_objects_must_fit_both_the_count_and_the_byte_limit() {
    let a = captured(1, 1);
    let b = captured(2, 2);
    let batches = || vec![first_row(&a.manifest.batches[0]), first_row(&b.manifest.batches[0])];
    let bytes = a.manifest.batches[0].bytes + b.manifest.batches[0].bytes;
    let fits = |max_objects, max_bytes| fitting(batches(), RecoveryPayloadBudget { max_objects, max_bytes });
    assert_eq!(fits(2, bytes).unwrap().len(), 2);
    assert!(fits(1, bytes).is_none());
    assert!(fits(2, bytes - 1).is_none());
}

#[tokio::test]
async fn recovering_unshown_rows_preserves_private_gaps_and_cannot_repair_a_damaged_proof() {
    let store = captured(1, 2);
    let range = committed(&store).await;
    let batch = &store.manifest.batches[0];
    let private = gap(batch, Some(1), EvidenceGapReason::DetailInRecovery);
    let missing_proof = gap(batch, None, EvidenceGapReason::Damaged);
    let damaged_row = gap(batch, Some(2), EvidenceGapReason::Damaged);
    let mut gaps = vec![private.clone(), missing_proof.clone(), damaged_row];
    let mut records = vec![];
    let mut metrics = CollectedEvidenceMetrics::default();
    restore(
        &range,
        &store,
        Originals::ForUnshownRows,
        RecoveryPayloadBudget::default(),
        &mut records,
        &mut gaps,
        &mut metrics,
    )
    .await
    .unwrap();
    assert_eq!(gaps, [private, missing_proof]);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].row_ordinal(), 2);
    assert_eq!(metrics.recovery_objects, 1);
    assert_eq!(metrics.recovery_bytes, batch.bytes);
}

/// The manifest is committed. Only the read of an object fails.
struct Refusal<'a> {
    store: &'a FixtureRecovery,
    failure: Error,
}

#[async_trait]
impl RecoveryRead<FixtureDomain> for Refusal<'_> {
    fn id(&self) -> &str {
        self.store.id()
    }
    async fn load(&self, range_id: &str) -> Result<RangeManifest<FixtureDomain>> {
        self.store.load(range_id).await
    }
    async fn capture_manifest(&self, capture: &CaptureIdentity) -> Result<RangeManifest<FixtureDomain>> {
        self.store.capture_manifest(capture).await
    }
    async fn open_object(&self, _: &PayloadObject) -> Result<RecoveryReader> {
        Err(self.failure.clone())
    }
}

async fn failed_read(originals: Originals, failure: Error) -> Result<Vec<EvidenceGapReason>> {
    let store = captured(1, 3);
    let range = committed(&store).await;
    let batch = &store.manifest.batches[0];
    let mut gaps = vec![
        gap(batch, Some(1), EvidenceGapReason::DetailInRecovery),
        gap(batch, Some(2), EvidenceGapReason::Damaged),
        gap(batch, Some(3), EvidenceGapReason::TooLargeForArchive),
    ];
    let mut records = vec![];
    let mut metrics = CollectedEvidenceMetrics::default();
    let recovery = Refusal { store: &store, failure };
    restore(&range, &recovery, originals, RecoveryPayloadBudget::default(), &mut records, &mut gaps, &mut metrics)
        .await?;
    assert!(records.is_empty());
    assert_eq!(metrics.recovery_objects, 1);
    Ok(gaps.into_iter().map(|gap| gap.reason).collect())
}

#[tokio::test]
async fn partial_reads_retain_public_copies_but_must_never_hide_a_timeout_or_cancellation() {
    use EvidenceGapReason::{Damaged, OriginalDamaged, OriginalUnavailable, TooLargeForArchive};
    let optional = Originals::WithinRoom;
    let unavailable = DeliveryProblem::NotReady.error();
    assert_eq!(
        failed_read(optional, unavailable.clone()).await.unwrap(),
        [OriginalUnavailable, Damaged, TooLargeForArchive]
    );
    assert_eq!(failed_read(optional, invalid()).await.unwrap(), [OriginalDamaged, Damaged, TooLargeForArchive]);
    assert_eq!(failed_read(Originals::Every, invalid()).await.unwrap(), [Damaged, Damaged, TooLargeForArchive]);
    assert_eq!(failed_read(Originals::Every, unavailable.clone()).await.unwrap_err().detail, unavailable.detail);
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut] {
        assert_eq!(failed_read(optional, stop.error()).await.unwrap_err().detail, stop.error().detail);
    }
}

#[tokio::test]
async fn an_unavailable_store_stops_later_requests_but_one_damaged_object_does_not() {
    let a = captured(1, 1);
    let b = captured(2, 1);
    let range = committed(&a).await;
    // Both object reads fail before any row is decoded. Use distinct real objects to observe dispatch.
    for (failure, opens, reason) in [
        (DeliveryProblem::NotReady.error(), 1, EvidenceGapReason::OriginalUnavailable),
        (invalid(), 2, EvidenceGapReason::OriginalDamaged),
    ] {
        let recovery = Refusal { store: &a, failure };
        let selected = vec![first_row(&a.manifest.batches[0]), first_row(&b.manifest.batches[0])];
        let mut gaps =
            selected.iter().map(|item| gap(item.batch, Some(1), EvidenceGapReason::DetailInRecovery)).collect();
        let mut metrics = CollectedEvidenceMetrics::default();
        let mut records = vec![];
        open(&range, &recovery, Originals::WithinRoom, selected, &mut records, &mut gaps, &mut metrics).await.unwrap();
        assert_eq!(metrics.recovery_objects, opens);
        assert!(records.is_empty());
        assert_eq!(gaps.len(), 2);
        assert!(gaps.iter().all(|gap| gap.reason == reason));
    }
}
