//! A primary archive read and its explicitly selected companions share one budget and cancellation owner.
use super::{ArchiveDomain, EvidenceRequest, EvidenceService};
use crate::evidence::{CompanionReadPlan, RetainedBaseline, check_primary};
use culprit_evidence::analytical::evidence::{EvidenceCapture, EvidenceFamily};
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_protocol::WarehousePrimary;
use culprit_read::cancellation::CollectionCancellation;

pub async fn read_captures<D: ArchiveDomain>(
    service: &EvidenceService<D>,
    request: &EvidenceRequest,
    companions: &CompanionReadPlan,
    cancellation: &CollectionCancellation,
) -> Result<ReadCaptures<D>> {
    request.validate()?;
    let mut session = service.session(request.budget, cancellation)?;
    let capture = session.read(&request.range_id, &request.families).await?;
    let activity = if let Some(range) = &companions.activity {
        check_primary(capture.source(), WarehousePrimary::PageWaits)?;
        Some(session.read(range, &[EvidenceFamily::ActivityObservations]).await?)
    } else {
        None
    };
    let baseline_selection = match (&companions.compilation_baseline, &companions.cache_baseline) {
        (Some(range), None) => Some((range, RetainedBaseline::Compilation)),
        (None, Some(range)) => Some((range, RetainedBaseline::CacheEntryMemory)),
        (None, None) => None,
        (Some(_), Some(_)) => return Err(DeliveryProblem::InvalidContract.error()),
    };
    let baseline = if let Some((range, baseline)) = baseline_selection {
        baseline.check_primary(capture.source())?;
        Some(session.read(range, &[EvidenceFamily::OperationalSamples]).await?)
    } else {
        None
    };
    let blocking = if let Some(range) = &companions.blocking {
        check_primary(capture.source(), WarehousePrimary::MaintenanceProgress)?;
        Some(session.read(range, &[EvidenceFamily::ActivityObservations]).await?)
    } else {
        None
    };
    let definitions = if let Some(definitions) = &companions.definitions {
        definitions.kind.check_primary(capture.source())?;
        Some(session.read(&definitions.range, &[definitions.kind.family()]).await?)
    } else {
        None
    };
    Ok(ReadCaptures { capture, activity, baseline, blocking, definitions })
}

pub struct ReadCaptures<D: ArchiveDomain> {
    pub capture: EvidenceCapture<D>,
    pub activity: Option<EvidenceCapture<D>>,
    pub baseline: Option<EvidenceCapture<D>>,
    pub blocking: Option<EvidenceCapture<D>>,
    pub definitions: Option<EvidenceCapture<D>>,
}

impl<D: ArchiveDomain> ReadCaptures<D> {
    pub fn originals(&self) -> impl Iterator<Item = &EvidenceCapture<D>> {
        std::iter::once(&self.capture)
            .chain(self.activity.iter())
            .chain(self.baseline.iter())
            .chain(self.blocking.iter())
            .chain(self.definitions.iter())
    }
    pub fn is_read_complete(&self) -> bool {
        self.originals().all(EvidenceCapture::is_read_complete)
    }
}
