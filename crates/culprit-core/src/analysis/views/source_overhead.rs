//! The capture binds the native session owner. Client accounting is shared with provider observations.
use crate::{SourceOverheadCaptureSummary, SourceOverheadEvidence, SourceOverheadReport};
use culprit_checks::views::source_overhead::{self as overhead, CaptureOrigin, Work};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error, t};

mod history;
pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Vec<crate::HistoricalSourceOverhead> {
    history::explain(snapshot)
}

pub fn explain(evidence: &SourceOverheadEvidence) -> Result<SourceOverheadReport> {
    report(evidence.summary()?, CaptureOrigin::Direct)
}

pub(super) fn work(metrics: &crate::telemetry::ReadWorkSummary) -> Result<Work<'_>> {
    Ok(Work {
        connection: metrics.connection_work.as_deref(),
        active_tasks: metrics.active_tasks,
        untracked_tasks: metrics.untracked_tasks,
        templates: &metrics.templates,
        native_interval: metrics.native_session_work.as_deref().map(|native| native.explanation()).transpose()?,
    })
}

fn report(evidence: SourceOverheadCaptureSummary, origin: CaptureOrigin) -> Result<SourceOverheadReport> {
    let explanation = overhead::capture(
        evidence.read_metrics.as_ref().map(work).transpose()?,
        &evidence.status,
        evidence.source_queries,
        origin,
    );
    Ok(SourceOverheadReport {
        connection_work: explanation.connection_work,
        evidence,
        template_order: explanation.template_order,
        title: t!("view.source_overhead.title"),
        summary: explanation.summary,
        limitations: explanation.limitations,
        native_interval: explanation.native_interval,
    })
}

/// Exact historical original. Current scan identity and clocks are deliberately not inputs.
pub fn explain_recorded(original: &crate::CapturedSourceAcquisition) -> Result<SourceOverheadReport> {
    if !original.is_valid() {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    let origin = match original.seal {
        crate::SourceAcquisitionSeal::Sealed => CaptureOrigin::SealedLocal,
        crate::SourceAcquisitionSeal::Provisional => CaptureOrigin::ProvisionalLocal,
    };
    report(original.summary.clone(), origin)
}

#[cfg(test)]
mod tests;
