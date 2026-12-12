//! A primary archive read and its explicitly selected companions share one budget and cancellation owner.
use super::{ArchiveDomain, EvidenceRequest, EvidenceService};
use crate::evidence::{Admission, CompanionReadPlan, ReadPlan, RetainedBaseline, check_primary};
use culprit_evidence::analytical::evidence::{EvidenceCapture, EvidenceFamily};
use culprit_model::{Result, Roster, error_detail::DeliveryProblem};
use culprit_protocol::WarehousePrimary;
use culprit_read::cancellation::CollectionCancellation;

pub async fn read_captures<D: ArchiveDomain>(
    service: &EvidenceService<D>,
    request: &EvidenceRequest,
    companions: &CompanionReadPlan,
    cancellation: &CollectionCancellation,
) -> Result<ReadCaptures<D>> {
    request.validate()?;
    companions.check_read(&request.range_id, &request.families)?;
    let mut session = service.session(request.budget, cancellation)?;
    let capture = session.read(&request.range_id, &request.families).await?;
    let selected = CompanionReads::bind(capture.source(), companions)?;
    let activity = session.read_companion(selected.activity).await?;
    let baseline = session.read_companion(selected.baseline).await?;
    let blocking = session.read_companion(selected.blocking).await?;
    let definitions = session.read_companion(selected.definitions).await?;
    Ok(ReadCaptures { capture, activity, baseline, blocking, definitions })
}

type Selection<'a> = (&'a str, EvidenceFamily);

struct CompanionReads<'a> {
    activity: Option<Selection<'a>>,
    baseline: Option<Selection<'a>>,
    blocking: Option<Selection<'a>>,
    definitions: Option<Selection<'a>>,
}

impl<'a> CompanionReads<'a> {
    fn bind(
        source: &impl culprit_evidence::reader_contract::archive::ArchiveSource,
        requested: &'a CompanionReadPlan,
    ) -> Result<Self> {
        let activity = if let Some(range) = &requested.activity {
            check_primary(source, WarehousePrimary::PageWaits)?;
            Some((range.as_str(), EvidenceFamily::ActivityObservations))
        } else {
            None
        };
        let baseline = match (&requested.compilation_baseline, &requested.cache_baseline) {
            (Some(range), None) => Some((range, RetainedBaseline::Compilation)),
            (None, Some(range)) => Some((range, RetainedBaseline::CacheEntryMemory)),
            (None, None) => None,
            (Some(_), Some(_)) => return Err(DeliveryProblem::InvalidContract.error()),
        };
        let baseline = if let Some((range, kind)) = baseline {
            kind.check_primary(source)?;
            Some((range.as_str(), EvidenceFamily::OperationalSamples))
        } else {
            None
        };
        let blocking = if let Some(range) = &requested.blocking {
            check_primary(source, WarehousePrimary::MaintenanceProgress)?;
            Some((range.as_str(), EvidenceFamily::ActivityObservations))
        } else {
            None
        };
        let definitions = if let Some(input) = &requested.definitions {
            input.kind.check_primary(source)?;
            Some((input.range.as_str(), input.kind.family()))
        } else {
            None
        };
        Ok(Self { activity, baseline, blocking, definitions })
    }
}

impl<D: ArchiveDomain> super::EvidenceSession<'_, D> {
    async fn read_companion(&mut self, selected: Option<Selection<'_>>) -> Result<Option<EvidenceCapture<D>>> {
        let Some((range, family)) = selected else { return Ok(None) };
        self.read(range, &[family]).await.map(Some)
    }
}

pub struct ReadCaptures<D: ArchiveDomain> {
    pub capture: EvidenceCapture<D>,
    pub activity: Option<EvidenceCapture<D>>,
    pub baseline: Option<EvidenceCapture<D>>,
    pub blocking: Option<EvidenceCapture<D>>,
    pub definitions: Option<EvidenceCapture<D>>,
}

impl<D: ArchiveDomain> ReadCaptures<D> {
    fn originals(&self) -> impl Iterator<Item = &EvidenceCapture<D>> {
        std::iter::once(&self.capture)
            .chain(self.activity.iter())
            .chain(self.baseline.iter())
            .chain(self.blocking.iter())
            .chain(self.definitions.iter())
    }
    /// Recheck the host's public plan against the exact originals it is about to render.
    /// A scoped interpreter validates the native relationship before admitting its owners.
    pub fn prepare_analysis(&self, plan: &ReadPlan, roster: &Roster) -> Result<()> {
        let admission = plan.check_selection(self.capture.range_id(), self.capture.families())?;
        let selected = CompanionReads::bind(self.capture.source(), &plan.companions)?;
        check_original(self.activity.as_ref(), selected.activity)?;
        check_original(self.baseline.as_ref(), selected.baseline)?;
        check_original(self.blocking.as_ref(), selected.blocking)?;
        check_original(self.definitions.as_ref(), selected.definitions)?;
        match admission {
            Admission::Scoped => Ok(()),
            Admission::Originals => culprit_evidence::original_projection::admit_captures_in(self.originals(), roster),
            Admission::Metadata => Err(DeliveryProblem::InvalidContract.error()),
        }
    }

    pub fn is_read_complete(&self) -> bool {
        self.originals().all(EvidenceCapture::is_read_complete)
    }
}

fn check_original<D: ArchiveDomain>(
    capture: Option<&EvidenceCapture<D>>,
    selected: Option<Selection<'_>>,
) -> Result<()> {
    match (capture, selected) {
        (None, None) => Ok(()),
        (Some(input), Some((range, family))) if input.range_id() == range && input.families() == [family] => Ok(()),
        _ => Err(DeliveryProblem::InvalidContract.error()),
    }
}
