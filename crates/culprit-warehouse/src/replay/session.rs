mod archive;
mod metadata;
mod original;
use super::{ArchiveDomain, EvidenceRequest, EvidenceService, capacity};
pub(super) use archive::KnownArchive;
use culprit_evidence::analytical::evidence::CollectedEvidenceMetrics;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::IncidentDiscoveryPage;
use culprit_evidence::analytical::evidence::IncidentDiscoveryRequest;
use culprit_evidence::analytical::evidence::Originals;
use culprit_evidence::analytical::evidence::{EvidenceCapture, EvidenceCaptureMetadata, SelectedEvidenceRecords};
use culprit_evidence::delivery::evidence::range_id_for;
use culprit_evidence::delivery::{object_store::TypedRecoveryReader, recovery::CommittedRange};
use culprit_evidence::original_projection::references::validate_capture_reference;
use culprit_model::{
    Error, ErrorDetail, Result, Roster,
    error_detail::{CollectionStop, DeliveryProblem},
    valid_digest,
};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, EvidenceGapReason};
pub(super) use metadata::MetadataAccounting;
pub use original::EvidenceMetadataLookup;
use original::OriginalRead;
pub(super) use original::metadata_reference;
use std::{future::Future, sync::Arc, time::Duration};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// One tenth of the time puts the answer together. Without it, a slow warehouse would leave an error and no answer.
const PART_TO_ANSWER: u32 = 10;

/// The caller's actual admission slot, retained across an owned read and any started pure CPU work.
/// It contains no native authority or serialized state and creates no independent admission gate.
#[derive(Clone)]
pub struct EvidenceReadPermit {
    _permit: std::sync::Arc<tokio::sync::OwnedSemaphorePermit>,
}
impl From<tokio::sync::OwnedSemaphorePermit> for EvidenceReadPermit {
    fn from(permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        Self { _permit: std::sync::Arc::new(permit) }
    }
}

/// One caller action owns the cumulative warehouse/recovery allowance and an absolute deadline.
/// Transports retain their own lifecycle limits; dropping a read does not prove remote cancellation.
pub struct EvidenceSession<'a, D: ArchiveDomain> {
    service: &'a EvidenceService<D>,
    cancellation: &'a CancellationToken,
    /// After this no read runs. What is left until the deadline belongs to the answer itself.
    reads_until: Instant,
    deadline: Instant,
    allowance: EvidenceReadBudget,
    remaining: Option<EvidenceReadBudget>,
    archive: Arc<KnownArchive<'a, D>>,
    metrics: CollectedEvidenceMetrics,
    permit: Option<EvidenceReadPermit>,
}

impl<'a, D: ArchiveDomain> EvidenceSession<'a, D> {
    pub(super) fn new(
        service: &'a EvidenceService<D>,
        budget: EvidenceReadBudget,
        cancellation: &'a CancellationToken,
    ) -> Result<Self> {
        budget.validate()?;
        let (now, time) = (Instant::now(), Duration::from_millis(u64::from(budget.timeout_ms)));
        Ok(Self {
            service,
            cancellation,
            reads_until: now + time - time / PART_TO_ANSWER,
            deadline: now + time,
            allowance: budget,
            remaining: Some(budget),
            archive: Arc::new(KnownArchive::new(service, budget)),
            metrics: CollectedEvidenceMetrics::default(),
            permit: None,
        })
    }

    pub fn retaining(mut self, permit: Option<EvidenceReadPermit>) -> Self {
        self.permit = permit;
        self
    }

    pub fn completed_metrics(&self) -> &CollectedEvidenceMetrics {
        &self.metrics
    }

    /// Whether another read may follow. A failed one takes along what is left.
    pub(super) fn can_go_on(&self) -> bool {
        self.remaining.is_some()
    }

    /// Whether this error only says that the allowance or the time for reads is used up. What was read before is still
    /// an answer then. A cancelled or failed read is none.
    pub(super) fn reached_limit(&self, error: &Error) -> bool {
        match &error.detail {
            Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)) => true,
            Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut)) => self.check().is_ok(),
            _ => false,
        }
    }

    /// Less than a quarter is left of something. A read that fails for want of it takes the rest along, so nothing large
    /// begins from here on.
    pub(super) fn is_nearly_spent(&self) -> bool {
        let Some(left) = &self.remaining else { return true };
        let all = &self.allowance;
        let is_low = |left: u64, all: u64| left < all / 4;
        let time = Duration::from_millis(u64::from(all.timeout_ms));
        Instant::now() + time / 4 > self.reads_until
            || is_low(left.max_queries.into(), all.max_queries.into())
            || is_low(left.max_rows.into(), all.max_rows.into())
            || is_low(left.max_bytes, all.max_bytes)
            || is_low(left.max_proof_bytes, all.max_proof_bytes)
    }

    /// Every read of this action opens it here.
    pub(super) fn archive(&self) -> Arc<KnownArchive<'a, D>> {
        self.archive.clone()
    }

    pub(super) fn roster(&self) -> &Roster {
        self.service.roster()
    }

    fn fence(&self) -> ReadFence {
        ReadFence { cancellation: self.cancellation.clone(), deadline: self.deadline }
    }
    pub(super) fn check(&self) -> Result<()> {
        self.fence().check()
    }

    /// CPU-only interpretation keeps the same action deadline/token and awaits its owned worker after cancellation.
    /// It cannot refill read allowances, open a source, or publish a result after the action fence closes.
    pub async fn analyze<T, F>(&mut self, analyze: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&ReadFence) -> Result<T> + Send + 'static,
    {
        let fence = self.fence();
        fence.check()?;
        let worker_fence = fence.clone();
        let permit = self.permit.clone();
        let language = culprit_model::i18n::current();
        let worker = tokio::task::spawn_blocking(move || -> Result<T> {
            // The actual CPU owner, rather than just its awaiting future, retains the caller's original slot.
            let _permit = permit;
            culprit_model::i18n::scope(&language.code, || {
                worker_fence.check()?;
                let result = analyze(&worker_fence)?;
                worker_fence.check()?;
                Ok(result)
            })
        });
        let result = worker.await.map_err(|_| DeliveryProblem::Storage.error())?;
        fence.check()?;
        result
    }

    pub async fn read(&mut self, range_id: &str, families: &[EvidenceFamily]) -> Result<EvidenceCapture<D>> {
        self.read_selected(range_id, families, None).await
    }

    /// Resolve the immutable range from the selected contract and original capture. Callers never supply a companion
    /// range SHA or substitute a current source. Pointer mismatch consumes this action just like any other failed read.
    pub async fn read_reference(
        &mut self,
        reference: &DiagnosticCaptureRef,
        families: &[EvidenceFamily],
    ) -> Result<EvidenceCapture<D>> {
        let range_id = range_id_for(&self.service.contract, &reference.capture)?;
        self.read_selected(&range_id, families, Some(reference)).await
    }

    async fn read_selected(
        &mut self,
        range_id: &str,
        families: &[EvidenceFamily],
        expected: Option<&DiagnosticCaptureRef>,
    ) -> Result<EvidenceCapture<D>> {
        let may_open_originals = self.allowance.recovery_payloads.is_some();
        self.read_with(
            range_id,
            |budget| {
                if may_open_originals && budget.recovery_payloads.is_none() {
                    return Err(capacity());
                }
                if expected.is_some_and(|reference| !reference.is_valid()) {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                EvidenceRequest { range_id: range_id.into(), families: families.to_vec(), budget }.validate()
            },
            |service, range, recovery, budget| async move {
                let capture = service.reader.read_capture(&range, families, budget, Some(&recovery)).await?;
                if let Some(reference) = expected {
                    validate_capture_reference(&capture, reference)?;
                }
                let metrics = capture.metrics().clone();
                Ok((capture, metrics))
            },
        )
        .await
    }

    /// Exact row receipts share this same action allowance. The result is only the requested positions;
    /// no complete native capture/population or current source authority is manufactured.
    pub async fn read_records(
        &mut self,
        references: &[DiagnosticEvidenceRef],
        originals: Originals,
    ) -> Result<SelectedEvidenceRecords<D>> {
        let first = references.first().ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        let range_id = range_id_for(&self.service.contract, &first.capture)?;
        let needs_originals = originals == Originals::Every && self.allowance.recovery_payloads.is_some();
        self.read_with(
            &range_id,
            |budget| {
                if references.len() > budget.max_rows as usize || needs_originals && budget.recovery_payloads.is_none()
                {
                    return Err(capacity());
                }
                if references.iter().any(|reference| {
                    !reference.can_be_opened()
                        || reference.capture != first.capture
                        || reference.manifest_sha256 != first.manifest_sha256
                        || reference.source_scope_id != first.source_scope_id
                }) {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                Ok(())
            },
            |service, range, recovery, budget| async move {
                let selected =
                    service.reader.read_records(&range, references, originals, budget, Some(&recovery)).await?;
                let metrics = selected.metrics().clone();
                Ok((selected, metrics))
            },
        )
        .await
    }

    /// Resolve this exact immutable header. NotCommitted is an authenticated recovery lookup outcome;
    /// it grants no original/native facts and spends the same action's actual metadata proof allowance.
    pub async fn lookup_metadata_reference(
        &mut self,
        reference: &DiagnosticCaptureRef,
    ) -> Result<EvidenceMetadataLookup<D>> {
        let range_id = range_id_for(&self.service.contract, &reference.capture)?;
        let archive = self.archive.clone();
        self.perform(
            |_| if reference.can_be_opened() { Ok(()) } else { Err(DeliveryProblem::InvalidContract.error()) },
            |_, budget, fence| async move {
                OriginalRead::open(&archive, &range_id, budget, fence).await?.metadata(reference).await
            },
        )
        .await
    }

    /// The capture of a range that the warehouse named. `choose` says from its original description which rows are worth a
    /// read. Without any, the warehouse isn't asked. A row too large for the archive stays a gap if its original has no room.
    pub(super) async fn read_named(
        &mut self,
        range_id: &str,
        choose: impl FnOnce(&D::Source) -> Result<Vec<EvidenceFamily>>,
    ) -> Result<NamedCapture<D>> {
        let archive = self.archive.clone();
        self.perform(
            |budget| match valid_digest(range_id) {
                true => budget.validate(),
                false => Err(DeliveryProblem::InvalidContract.error()),
            },
            |_, budget, fence| async move {
                let original = OriginalRead::open(&archive, range_id, budget, fence).await?;
                let source = match original.source() {
                    Ok(source) => source,
                    Err(reason) => return Ok((NamedCapture::Missing(reason), original.usage()?)),
                };
                let families = choose(source)?;
                if families.is_empty() {
                    return Ok((NamedCapture::NotWanted, original.usage()?));
                }
                let read = |service: &'a EvidenceService<D>, range, recovery, budget| async move {
                    let (reader, originals) = (&service.reader, Originals::WithinRoom);
                    let capture =
                        reader.read_capture_with(&range, &families, originals, budget, Some(&recovery)).await?;
                    let metrics = capture.metrics().clone();
                    Ok((NamedCapture::Read(Box::new(capture)), metrics))
                };
                original.read(read).await
            },
        )
        .await
    }

    /// Reads only original capture metadata and its publication proof using this same action allowance.
    pub async fn read_metadata(&mut self, range_id: &str) -> Result<EvidenceCaptureMetadata<D>> {
        self.read_with(
            range_id,
            |_| Ok(()),
            |service, range, _recovery, budget| async move {
                let metadata = service.reader.read_metadata(&range, budget).await?;
                let metrics = metadata.metrics().clone();
                Ok((metadata, metrics))
            },
        )
        .await
    }

    /// Discovery rows are bounded hints and use this same action allowance. No source database is opened.
    pub async fn incident_candidates(&mut self, request: &IncidentDiscoveryRequest) -> Result<IncidentDiscoveryPage> {
        self.perform(
            |budget| request.within_budget(budget).map(|_| ()),
            |service, budget, fence| async move {
                fence.check()?;
                let page = service.reader.incident_candidates(&service.contract, request, budget).await?;
                let used = SessionUsage { metrics: page.metrics.clone(), candidate_rows: page.charged_candidate_rows };
                Ok((page, used))
            },
        )
        .await
    }

    async fn read_with<T, F, Reading>(
        &mut self,
        range_id: &str,
        validate: impl FnOnce(EvidenceReadBudget) -> Result<()>,
        read: F,
    ) -> Result<T>
    where
        F: FnOnce(&'a EvidenceService<D>, CommittedRange<D>, TypedRecoveryReader<D>, EvidenceReadBudget) -> Reading,
        Reading: Future<Output = Result<(T, CollectedEvidenceMetrics)>>,
    {
        let archive = self.archive.clone();
        self.perform(
            |budget| {
                if !valid_digest(range_id) {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                validate(budget)
            },
            |_, budget, fence| async move {
                OriginalRead::open(&archive, range_id, budget, fence).await?.read(read).await
            },
        )
        .await
    }

    pub(super) async fn perform<T, E, F, Reading>(
        &mut self,
        validate: impl FnOnce(EvidenceReadBudget) -> std::result::Result<(), E>,
        read: F,
    ) -> std::result::Result<T, E>
    where
        E: From<Error>,
        F: FnOnce(&'a EvidenceService<D>, EvidenceReadBudget, ReadFence) -> Reading,
        Reading: Future<Output = std::result::Result<(T, SessionUsage), E>>,
    {
        // Failed or cancelled work may have consumed an unreturned response. Its allowance cannot be renewed.
        let budget = prepare_budget(self.remaining.take().ok_or_else(capacity)?, 0)?;
        validate(budget)?;
        if Instant::now() >= self.reads_until {
            return Err(CollectionStop::TimedOut.error().into());
        }
        let fence = self.fence();
        let (result, used) = tokio::select! {
            biased;
            _ = self.cancellation.cancelled() => return Err(CollectionStop::Cancelled.error().into()),
            result = tokio::time::timeout_at(self.reads_until, read(self.service, budget, fence)) => {
                result.map_err(|_| CollectionStop::TimedOut.error())??
            }
        };
        if Instant::now() >= self.deadline {
            return Err(CollectionStop::TimedOut.error().into());
        }
        // A final ready response can signal cancellation in the same poll that completed the read branch.
        // The consumed action cannot return evidence or regain allowance after that signal.
        if self.cancellation.is_cancelled() {
            return Err(CollectionStop::Cancelled.error().into());
        }
        let remaining = used.remaining(budget)?;
        add_metrics(&mut self.metrics, &used.metrics)?;
        self.metrics.root = self.archive.root();
        self.remaining = Some(remaining);
        Ok(result)
    }
}

/// What came of a range that the warehouse named.
pub(super) enum NamedCapture<D: ArchiveDomain> {
    Read(Box<EvidenceCapture<D>>),
    /// The recovery store has no such capture, or a damaged one.
    Missing(EvidenceGapReason),
    NotWanted,
}

#[derive(Clone)]
pub struct ReadFence {
    cancellation: CancellationToken,
    deadline: Instant,
}
impl ReadFence {
    pub fn check(&self) -> Result<()> {
        if self.cancellation.is_cancelled() {
            return Err(CollectionStop::Cancelled.error());
        }
        if Instant::now() >= self.deadline {
            return Err(CollectionStop::TimedOut.error());
        }
        Ok(())
    }
}

pub(super) struct SessionUsage {
    pub(super) metrics: CollectedEvidenceMetrics,
    pub(super) candidate_rows: u32,
}

impl SessionUsage {
    fn remaining(&self, mut budget: EvidenceReadBudget) -> Result<EvidenceReadBudget> {
        let used = &self.metrics;
        let rows = used.selected_rows.checked_add(self.candidate_rows).ok_or_else(capacity)?;
        budget.max_rows = budget.max_rows.checked_sub(rows).ok_or_else(capacity)?;
        budget.max_queries = budget.max_queries.checked_sub(used.queries).ok_or_else(capacity)?;
        let read_bytes = used.response_bytes.max(used.expanded_bytes);
        budget.max_bytes = budget.max_bytes.checked_sub(read_bytes).ok_or_else(capacity)?;
        budget.max_proof_bytes = budget.max_proof_bytes.checked_sub(used.proof_bytes).ok_or_else(capacity)?;
        if let Some(recovery) = &mut budget.recovery_payloads {
            recovery.max_objects = recovery.max_objects.checked_sub(used.recovery_objects).ok_or_else(capacity)?;
            recovery.max_bytes = recovery.max_bytes.checked_sub(used.recovery_bytes).ok_or_else(capacity)?;
        }
        Ok(budget)
    }

    /// Discovery includes the look-ahead candidate. Every following read shares what remains of this action.
    pub(super) fn next_read(
        &self,
        budget: EvidenceReadBudget,
        accounting: &MetadataAccounting,
    ) -> Result<EvidenceReadBudget> {
        prepare_budget(self.remaining(budget)?, accounting.work()?.bytes)
    }

    pub(super) fn record(&mut self, metrics: &CollectedEvidenceMetrics) -> Result<()> {
        add_metrics(&mut self.metrics, metrics)
    }

    pub(super) fn include_metadata(&mut self, bytes: u64) -> Result<()> {
        self.metrics.proof_bytes = self.metrics.proof_bytes.checked_add(bytes).ok_or_else(capacity)?;
        Ok(())
    }
}

/// An allowance for originals that is used up is none any more. Whatever needs no original goes on.
fn prepare_budget(mut budget: EvidenceReadBudget, metadata_bytes: u64) -> Result<EvidenceReadBudget> {
    budget.recovery_payloads = budget.recovery_payloads.filter(|left| left.max_objects > 0 && left.max_bytes > 0);
    budget.page_rows = budget.page_rows.min(budget.max_rows);
    budget.page_bytes = u64::from(budget.page_bytes).min(budget.max_bytes) as u32;
    budget.max_proof_bytes = budget.max_proof_bytes.checked_sub(metadata_bytes).ok_or_else(capacity)?;
    budget.validate()?;
    Ok(budget)
}

fn add_metrics(total: &mut CollectedEvidenceMetrics, used: &CollectedEvidenceMetrics) -> Result<()> {
    macro_rules! add { ($($field:ident),+) => { $(total.$field = total.$field.checked_add(used.$field).ok_or_else(capacity)?;)+ }; }
    add!(
        selected_rows,
        queries,
        pages,
        returned_rows,
        response_bytes,
        expanded_bytes,
        proof_bytes,
        recovery_objects,
        recovery_bytes
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;

    fn capture(response_bytes: u64, expanded_bytes: u64) -> SessionUsage {
        SessionUsage {
            metrics: CollectedEvidenceMetrics { response_bytes, expanded_bytes, ..Default::default() },
            candidate_rows: 0,
        }
    }

    #[test]
    fn each_capture_spends_the_larger_of_wire_and_expansion_on_one_session_budget() {
        const MIB: u64 = 1024 * 1024;
        let budget = EvidenceReadBudget { max_bytes: 12 * MIB, ..Default::default() };
        let first = capture(MIB, 8 * MIB);
        let remaining = first.remaining(budget).unwrap();
        assert_eq!(remaining.max_bytes, 4 * MIB);
        assert!(capture(MIB, 4 * MIB + 1).remaining(remaining).is_err());
        assert!(capture(4 * MIB + 1, MIB).remaining(remaining).is_err());

        let second = capture(4 * MIB, MIB);
        assert_eq!(second.remaining(remaining).unwrap().max_bytes, 0);
        let mut totals = first.metrics;
        add_metrics(&mut totals, &second.metrics).unwrap();
        assert_eq!(totals.response_bytes, 5 * MIB);
        assert_eq!(totals.expanded_bytes, 9 * MIB);
    }

    #[test]
    fn a_read_goes_on_after_the_last_original_that_it_may_open() {
        let all = RecoveryPayloadBudget { max_objects: 1, max_bytes: 4096 };
        let budget = EvidenceReadBudget { recovery_payloads: Some(all), ..Default::default() };
        for (objects, bytes, has_room) in [(0, 0, true), (1, 1024, false), (0, 4096, false)] {
            let mut read = capture(1, 1);
            (read.metrics.recovery_objects, read.metrics.recovery_bytes) = (objects, bytes);
            let next = prepare_budget(read.remaining(budget).unwrap(), 0).unwrap();
            let is_left = next.recovery_payloads.is_some();
            assert_eq!(is_left, has_room, "{objects} originals with {bytes} bytes");
        }
    }
}
