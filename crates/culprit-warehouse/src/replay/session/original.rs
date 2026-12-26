//! The existing one-root/index/manifest loader and metadata allowance. Absence is a value ONLY after a valid root.
use super::{
    ArchiveDomain, CollectedEvidenceMetrics, CommittedRange, DeliveryProblem, DiagnosticCaptureRef,
    EvidenceCaptureMetadata, EvidenceReadBudget, EvidenceService, Future, MetadataAccounting, ReadFence, Result,
    SessionUsage, TypedRecoveryReader, capacity, ranges::KnownRanges,
};
use std::sync::Arc;

/// An exact original could not be located as committed in this selected recovery namespace. This is not a
/// fabricated source header, proof of deletion, native recovery, or permission to substitute a current capture.
#[derive(Debug)]
pub enum EvidenceMetadataLookup<D: ArchiveDomain> {
    Available(Box<EvidenceCaptureMetadata<D>>),
    NotCommitted,
}

pub(super) struct OriginalRead<'a, D: ArchiveDomain> {
    service: &'a EvidenceService<D>,
    recovery: TypedRecoveryReader<D>,
    range: Option<CommittedRange<D>>,
    accounting: Arc<MetadataAccounting>,
    budget: EvidenceReadBudget,
    fence: ReadFence,
}
impl<'a, D: ArchiveDomain> OriginalRead<'a, D> {
    pub(super) async fn open(
        service: &'a EvidenceService<D>,
        range_id: &str,
        ranges: &KnownRanges<D>,
        budget: EvidenceReadBudget,
        fence: ReadFence,
    ) -> Result<Self> {
        let accounting = MetadataAccounting::new(
            service.recovery.clone(),
            budget.max_queries,
            budget.max_proof_bytes,
            fence.clone(),
        );
        // Missing/unvalidated root, transport, permission and integrity failures remain errors.
        let recovery = TypedRecoveryReader::open(accounting.clone(), service.contract.clone()).await?;
        let range = match ranges.open(&recovery, range_id).await {
            Ok(range) => Some(range),
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::NotReady)) => None,
            Err(error) => return Err(error),
        };
        fence.check()?;
        Ok(Self { service, recovery, range, accounting, budget, fence })
    }
    pub(super) fn is_committed(&self) -> bool {
        self.range.is_some()
    }
    /// What was read, in the words of the original manifest. `None` if there is none.
    pub(super) fn source(&self) -> Option<&D::Source> {
        self.range.as_ref().map(|range| &range.manifest().source)
    }
    /// What it took to find out where the original is, or that there is none.
    pub(super) fn usage(&self) -> Result<SessionUsage> {
        self.fence.check()?;
        let metrics = CollectedEvidenceMetrics { proof_bytes: self.accounting.work()?.bytes, ..Default::default() };
        Ok(SessionUsage { metrics, candidate_rows: 0 })
    }
    pub(super) async fn read<T, F, Reading>(self, read: F) -> Result<(T, SessionUsage)>
    where
        F: FnOnce(&'a EvidenceService<D>, CommittedRange<D>, TypedRecoveryReader<D>, EvidenceReadBudget) -> Reading,
        Reading: Future<Output = Result<(T, CollectedEvidenceMetrics)>>,
    {
        let budget = super::prepare_budget(self.budget, self.accounting.work()?.bytes)?;
        self.fence.check()?;
        let range = self.range.ok_or_else(|| DeliveryProblem::NotReady.error())?;
        let (result, mut metrics) = read(self.service, range, self.recovery, budget).await?;
        metrics.proof_bytes = metrics.proof_bytes.checked_add(self.accounting.work()?.bytes).ok_or_else(capacity)?;
        Ok((result, SessionUsage { metrics, candidate_rows: 0 }))
    }
    pub(super) async fn metadata(
        self,
        reference: &DiagnosticCaptureRef,
    ) -> Result<(EvidenceMetadataLookup<D>, SessionUsage)> {
        if !self.is_committed() {
            return Ok((EvidenceMetadataLookup::NotCommitted, self.usage()?));
        }
        self.read(|service, range, _recovery, budget| async move {
            let metadata = service.reader.read_metadata(&range, budget).await?;
            if !reference.means(&metadata_reference(&metadata)?) {
                return Err(DeliveryProblem::Integrity.error());
            }
            let metrics = metadata.metrics().clone();
            Ok((EvidenceMetadataLookup::Available(Box::new(metadata)), metrics))
        })
        .await
    }
}

pub(in crate::replay) fn metadata_reference<D: ArchiveDomain>(
    metadata: &EvidenceCaptureMetadata<D>,
) -> Result<DiagnosticCaptureRef> {
    Ok(DiagnosticCaptureRef {
        capture: metadata.capture().clone(),
        manifest_sha256: metadata.capture_manifest_sha256().into(),
        source_scope_id: D::captured_range(metadata.source())?.scope_id,
    })
}
