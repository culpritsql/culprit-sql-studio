//! Only an authenticated original from the selected journal binding may carry acquisition overhead.
use super::{CapturedScanEvidence, Snapshot};
use crate::{LocalCaptureAnalysisKind, LocalCapturedAnalysis, ScanAttachment};
use culprit_model::error_detail::DeliveryProblem;

impl ScanAttachment {
    pub const SOURCE_OVERHEAD: Self = Self::new(LocalCaptureAnalysisKind::SourceOverhead, |captured, owner| {
        let LocalCapturedAnalysis::SourceOverhead(source) = captured else {
            return Err(DeliveryProblem::InvalidContract.error());
        };
        Ok(CapturedScanEvidence::authenticated(owner, source.into_original()?, Snapshot::append_source_acquisition))
    });
}
