//! Only an authenticated original from the selected journal binding may carry acquisition overhead.
use super::{AttachmentOption, CapturedScanEvidence, ScanAttachment, Snapshot};
use crate::{LocalCaptureAnalysisKind, LocalCapturedAnalysis};
use culprit_model::error_detail::DeliveryProblem;

pub(super) fn option() -> AttachmentOption {
    let help = culprit_model::catalog_key!("view.source_overhead.intake");
    ScanAttachment::SOURCE_OVERHEAD.option("source-overhead-capture", help)
}

impl ScanAttachment {
    pub const SOURCE_OVERHEAD: Self = Self::new(LocalCaptureAnalysisKind::SourceOverhead, |captured, owner| {
        let LocalCapturedAnalysis::SourceOverhead(source) = captured else {
            return Err(DeliveryProblem::InvalidContract.error());
        };
        Ok(CapturedScanEvidence::authenticated(owner, source.into_original()?, Snapshot::append_source_acquisition))
    });
}
