//! A primary archive read and its explicitly selected companions share one budget and cancellation owner.
use super::{EvidenceRequest, EvidenceService, RetainedBaseline, RetainedDefinition};
use culprit_core::{
    Result,
    evidence::EvidenceCapture,
    telemetry::{DeliveryProblem, NativeIdentity},
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_read::cancellation::CollectionCancellation;
use culprit_warehouse::evidence::Analysis;

pub struct ReadPlan {
    pub families: Vec<EvidenceFamily>,
    pub analysis: Option<Analysis>,
    pub population: Option<NativeIdentity>,
    pub companions: CompanionReadPlan,
}

#[derive(Default)]
pub struct CompanionReadPlan {
    pub activity: Option<String>,
    pub compilation_baseline: Option<String>,
    pub cache_baseline: Option<String>,
    pub blocking: Option<String>,
    pub definitions: Option<DefinitionRead>,
}

pub struct DefinitionRead {
    pub range: String,
    pub kind: RetainedDefinition,
}

pub async fn read_captures(
    service: &EvidenceService,
    request: &EvidenceRequest,
    companions: &CompanionReadPlan,
    cancellation: &CollectionCancellation,
) -> Result<ReadCaptures> {
    let mut session = service.session(request.budget, cancellation)?;
    let capture = session.read(&request.range_id, &request.families).await?;
    let activity = if let Some(range) = &companions.activity {
        if culprit_core::PageWaitActivityEvidence::declared_parent(capture.source()).is_none() {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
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
        if capture.source().observation.maintenance_progress_result().is_none() {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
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

pub struct ReadCaptures {
    pub capture: EvidenceCapture,
    pub activity: Option<EvidenceCapture>,
    pub baseline: Option<EvidenceCapture>,
    pub blocking: Option<EvidenceCapture>,
    pub definitions: Option<EvidenceCapture>,
}

impl ReadCaptures {
    pub(crate) fn iter(&self) -> impl Iterator<Item = &EvidenceCapture> {
        std::iter::once(&self.capture)
            .chain(self.activity.iter())
            .chain(self.baseline.iter())
            .chain(self.blocking.iter())
            .chain(self.definitions.iter())
    }
    pub fn is_read_complete(&self) -> bool {
        self.iter().all(EvidenceCapture::is_read_complete)
    }
}
