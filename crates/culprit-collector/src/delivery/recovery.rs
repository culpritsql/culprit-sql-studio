//! Recovery scheduling and publication obligations, separate from shared read and mutation capabilities.
use crate::delivery::evidence::PreparedRange;
use async_trait::async_trait;
use culprit_evidence::delivery::heads::{DiagnosticHeadPage, capture_reference};
use culprit_evidence::delivery::range::RangeDomain;
use culprit_evidence::delivery::{mutations::*, recovery::*, sign_in::SignIn};
pub use culprit_evidence::delivery::{
    range::RangeManifest,
    recovery::{CommittedRange, PendingPage, RecoveryPage},
};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::{DiagnosticEvidenceRef, ExportedRecord, RetainedRecord, TelemetryStream};
use serde::de::DeserializeOwned;
#[async_trait]
pub trait StreamCheckpointRead: Send + Sync {
    fn store_id(&self) -> &str;
    /// The newest position of each stream, with its key.
    async fn stream_checkpoints(&self) -> Result<Vec<(String, String)>>;
}

/// The store didn't answer, or it let nobody in. Whoever needs it tries again later. Any other answer, good or bad, is
/// another error.
pub fn unreachable(error: &culprit_model::Error) -> bool {
    SignIn::of(error).is_some()
        || error.detail == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Transport))
}

/// The archive answered, and the object isn't there (`NotReady`), or it isn't what the collector wrote. That stays so,
/// so nobody waits for it. An archive that doesn't answer or refuses access is another error. One of another
/// version isn't lost either. It is refused as a whole when it is opened.
pub fn is_lost(error: &culprit_model::Error) -> bool {
    use DeliveryProblem::{Integrity, InvalidContract, NotReady};
    matches!(error.detail, Some(culprit_model::ErrorDetail::Delivery(Integrity | InvalidContract | NotReady)))
}

/// The object is lost, or it is intact but more than its reader may take at once. A diagnosis has to do without either.
pub fn is_unusable(error: &culprit_model::Error) -> bool {
    is_lost(error) || error.detail == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Capacity))
}

/// Why evidence that a question or a diagnosis needs can't be used. This is told apart from an archive that doesn't answer and
/// from a queue that is full for now: those are over after a while, and nobody has to look at the sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceProblem {
    /// Neither the queue nor the archive has it.
    MissingCapture,
    /// It is intact, and more than its reader takes at once.
    OversizedItem,
    /// It isn't what the collector wrote, or a part of it is gone.
    DamagedCapture,
}
impl EvidenceProblem {
    pub fn of(error: &culprit_model::Error) -> Option<Self> {
        use culprit_model::{ErrorDetail, error_detail::OutboxProblem};
        match error.detail {
            Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)) => Some(Self::OversizedItem),
            Some(
                ErrorDetail::Delivery(DeliveryProblem::NotReady) | ErrorDetail::Outbox(OutboxProblem::MissingCapture),
            ) => Some(Self::MissingCapture),
            _ => is_lost(error).then_some(Self::DamagedCapture),
        }
    }
    pub fn reason(self) -> &'static str {
        match self {
            Self::MissingCapture => "missing-capture",
            Self::OversizedItem => "oversized-item",
            Self::DamagedCapture => "damaged-capture",
        }
    }
}

/// Such an object never fits, so its error isn't the one of a queue that is full for now.
pub fn too_large(bytes: u64, limit: u64) -> culprit_model::Error {
    // Rounded, a sample just over the limit would look like one that fits.
    let exact = |bytes: u64| culprit_model::format::digits(bytes.to_string());
    let message = culprit_model::message!("outbox.sample_too_large", bytes = exact(bytes), limit = exact(limit));
    culprit_model::Error::new(culprit_model::ErrorCode::QueryFailed, message)
        .with_detail(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Capacity))
}

/// Every request since then failed.
#[derive(Clone, Debug)]
pub struct ArchiveSilence {
    pub since: tokio::time::Instant,
    pub last_asked: tokio::time::Instant,
    /// Why nobody could sign in to the archive. None when the archive itself doesn't answer.
    pub sign_in: Option<String>,
}

#[async_trait]
pub trait RecoveryStore<D: RangeDomain>: RecoveryWrite<D> {
    /// None while the archive answers, and for a store that can't tell.
    fn silence(&self) -> Option<ArchiveSilence> {
        None
    }
    async fn checkpoint_head(&self) -> Result<Option<String>>;
    /// A complete committed capture of this exact native range. Never inferred from a latest-N scan.
    async fn captured_range(
        &self,
        range: &culprit_protocol::CapturedRange,
    ) -> Result<Option<culprit_model::CaptureIdentity>>;

    /// Cold recovery enumerates unpublished work, rather than replaying the entire retained history.
    async fn pending_ranges(&self, cursor: Option<&str>, limit: u32, order: RecoveryOrder) -> Result<PendingPage>;
    /// Native inputs still lacking their initial diagnostic checkpoint, including already-published captures.
    async fn pending_diagnostic_inputs(&self, cursor: Option<&str>, limit: u32) -> Result<RecoveryPage<D>>;
    /// Exact current obligation membership for an authenticated native capture. Sequence maxima prove no absence.
    async fn diagnostic_input_pending(
        &self,
        input: &culprit_protocol::DiagnosticCaptureRef,
        controller_version: u32,
    ) -> Result<bool>;
    async fn retire(&self, fence: &Fence, publication: &super::sink::PublishedRange) -> Result<()>;
    /// Latest full diagnostic working set per target and controller scope.
    async fn diagnostic_heads(&self, cursor: Option<&str>, limit: u32) -> Result<DiagnosticHeadPage>;
    /// Complete membership in this store's committed original-group index, independent of capture identity.
    /// Every selected key has an explicit present/absent result from one validated root snapshot. Pointers remain
    /// hints: their immutable bodies and exact receipt positions must be authenticated before reuse.
    async fn diagnostic_original_groups(
        &self,
        keys: &[String],
    ) -> Result<culprit_evidence::delivery::originals::OriginalHistoryLookup>;

    /// One-key convenience uses the same complete selected lookup; it never falls back to a history walk.
    async fn diagnostic_original_group(
        &self,
        key: &str,
    ) -> Result<Option<culprit_evidence::delivery::originals::OriginalHistoryPointer>> {
        let keys = [key.to_owned()];
        self.diagnostic_original_groups(&keys).await?.into_one(key)
    }
}
/// The archive answers several requests at once, so nobody has to wait for one manifest after the other.
pub async fn load_side_by_side<D: RangeDomain>(
    store: &dyn RecoveryRead<D>,
    range_ids: impl IntoIterator<Item = &String>,
) -> Vec<Result<RangeManifest<D>>> {
    futures_util::future::join_all(range_ids.into_iter().map(|range_id| store.load(range_id))).await
}
pub async fn stage_and_commit<D: RangeDomain>(
    store: &dyn RecoveryWrite<D>,
    fence: &Fence,
    expected_head: Option<&str>,
    prepared: &PreparedRange<D>,
) -> Result<CommittedRange<D>> {
    let manifest = prepared.manifest();
    manifest.validate()?;
    if store.id() != fence.store_id() {
        return Err(locate_error!(DeliveryProblem::Fenced.error()));
    }
    let mut staged = vec![];
    for (payload, path) in prepared.payloads() {
        staged.push(stage_payload(store, &payload, &path).await?);
    }
    commit_staged(store, fence, expected_head, prepared.manifest.clone(), &staged).await
}

pub struct PositionBudget {
    pub bytes: u64,
    pub rows: usize,
}

/// Authenticate every selected stream through EOF, including rows the host does not retain.
pub async fn read_positions<D, Row>(
    store: &dyn RecoveryRead<D>,
    manifest: &RangeManifest<D>,
    only: Option<TelemetryStream>,
    budget: PositionBudget,
    retain: impl Fn(&Row) -> bool,
    mut observe: impl FnMut(&Row),
) -> Result<Vec<(u32, ExportedRecord<Row>)>>
where
    D: RangeDomain,
    Row: RetainedRecord<Source = D::Source> + DeserializeOwned,
{
    let batches =
        manifest.batches.iter().filter(|batch| only.is_none_or(|stream| stream == batch.stream)).collect::<Vec<_>>();
    let bytes = batches.iter().map(|batch| batch.bytes).sum::<u64>();
    if bytes > budget.bytes {
        return Err(locate_error!(too_large(bytes, budget.bytes)));
    }
    if batches.iter().map(|batch| batch.rows.len()).sum::<usize>() > budget.rows {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    let mut output = vec![];
    for batch in batches {
        let mut records = TypedRecoveryRecords::<ExportedRecord<Row>>::open(store, batch).await?;
        let mut ordinal = 0;
        while let Some(row) = records.next().await? {
            batch.validate_row(&manifest.source, &manifest.capture, ordinal + 1, &row)?;
            observe(&row.record);
            if retain(&row.record) {
                output.push((
                    u32::try_from(ordinal).map_err(|_| {
                        locate_error!(
                            DeliveryProblem::Integrity.error(),
                            "delivery.diagnostic_recovery.positions.ordinal_fits"
                        )
                    })?,
                    row,
                ));
            }
            ordinal += 1;
        }
        if ordinal != batch.rows.len() {
            return Err(locate_error!(
                DeliveryProblem::Integrity.error(),
                "delivery.diagnostic_recovery.positions.row_count_matches"
            ));
        }
    }
    Ok(output)
}

/// Checks the original committed manifest attestation and exact row position without opening raw payloads.
pub fn verify_reference<D: RangeDomain>(manifest: &RangeManifest<D>, reference: &DiagnosticEvidenceRef) -> Result<()> {
    manifest.validate()?;
    if !reference.is_valid() || capture_reference(manifest)? != reference.capture_ref() {
        return Err(locate_error!(
            DeliveryProblem::Integrity.error(),
            "delivery.diagnostic_recovery.reference.valid_for_capture"
        ));
    }
    let batch = manifest
        .batches
        .iter()
        .find(|batch| batch.stream == reference.stream && batch.batch_id == reference.batch_id)
        .ok_or_else(|| {
            locate_error!(DeliveryProblem::Integrity.error(), "delivery.diagnostic_recovery.reference.batch_present")
        })?;
    let receipt = batch.rows.get(reference.row_ordinal as usize).ok_or_else(|| {
        locate_error!(DeliveryProblem::Integrity.error(), "delivery.diagnostic_recovery.reference.row_ordinal_present")
    })?;
    if receipt.record_id.as_deref() != Some(reference.record_id.as_str())
        || receipt.key.row_ordinal.checked_sub(1) != Some(reference.row_ordinal)
        || receipt.payload_digest != reference.payload_sha256
        || receipt.key.representation_version != reference.representation_version
        || receipt.native_key != reference.native_key
    {
        return Err(locate_error!(
            DeliveryProblem::Integrity.error(),
            "delivery.diagnostic_recovery.reference.receipt_matches"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_evidence::analytical::{
        catalog::PhysicalCatalog,
        test_support::{FixtureRecovery, JsonProjection},
    };
    use culprit_model::plan::digest;

    /// Somebody who opens the evidence of an incident would read another row as its proof.
    #[test]
    fn a_reference_opens_only_the_row_that_it_was_made_from() {
        let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
        let FixtureRecovery { manifest, row, .. } = FixtureRecovery::new("file:warehouse", &catalog).unwrap();
        let manifest_sha256 = &manifest.capture_manifest_sha256;
        let own = DiagnosticEvidenceRef::from_export(&manifest.source, manifest_sha256, &row, 0).unwrap();
        verify_reference(&manifest, &own).unwrap();
        let refused = |change: fn(&mut DiagnosticEvidenceRef)| {
            let mut reference = own.clone();
            change(&mut reference);
            let error = verify_reference(&manifest, &reference).unwrap_err();
            error.diagnostic().unwrap().locator_in_test().unwrap().to_owned()
        };
        let other = "delivery.diagnostic_recovery.reference.receipt_matches";
        assert_eq!(refused(|reference| reference.record_id = digest(b"another row").into()), other);
        assert_eq!(refused(|reference| reference.payload_sha256 = digest(b"other values").into()), other);
        let missing = "delivery.diagnostic_recovery.reference.row_ordinal_present";
        assert_eq!(refused(|reference| reference.row_ordinal = 1), missing);
    }

    #[test]
    fn only_an_answer_about_the_object_itself_says_that_it_is_lost() {
        use DeliveryProblem::*;
        for problem in [NotReady, Integrity, InvalidContract] {
            assert!(is_lost(&problem.error()) && is_unusable(&problem.error()), "{problem:?}");
        }
        assert!(is_unusable(&Capacity.error()) && !is_lost(&Capacity.error()));
        for problem in [Storage, Conflict, Fenced, DestinationChanged, UnsupportedSchema, OtherColumns] {
            assert!(!is_unusable(&problem.error()) && !unreachable(&problem.error()), "{problem:?}");
        }
        for problem in [Transport, ArchiveSignIn, WarehouseSignIn] {
            assert!(!is_unusable(&problem.error()) && unreachable(&problem.error()), "{problem:?}");
        }
    }
}
