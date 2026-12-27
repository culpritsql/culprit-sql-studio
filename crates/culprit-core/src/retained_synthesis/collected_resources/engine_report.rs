//! A report that only one engine has, from an authenticated capture and without the scan it came from.
use super::{EvidenceCapture, Result};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::{
    RetainedAccess,
    operational_reports::{explain_original, explain_original_history, require_dataset},
};
use crate::{EngineReport, EngineReportKind};
use culprit_evidence::original_projection::references::validate_capture;
use culprit_model::{Roster, error_detail::DeliveryProblem};

pub fn engine_report_in(
    capture: &EvidenceCapture,
    roster: &Roster,
    kind: EngineReportKind,
) -> Result<CollectedResourceAnalysis<EngineReport>> {
    let unsupported = || DeliveryProblem::UnsupportedSchema.error();
    let source = capture.source();
    // First establish whether the capture answers the question. A different dataset is still a valid capture,
    // even when the host does not have the engine that supplied it.
    let explain = if let Some(history) = kind.history() {
        history.accepts(&source.target)?;
        source.observation.samples().ok_or_else(unsupported)?;
        validate_capture(capture)?;
        explain_original_history
    } else {
        let header = source.observation.snapshot().ok_or_else(unsupported)?;
        kind.saved().ok_or_else(unsupported)?.accepts(&source.target, header)?;
        require_dataset(capture, header.dataset)?;
        explain_original
    };
    let access = RetainedAccess::resolve(roster, source.target.engine())?;
    let report = explain(kind, &capture.verified_original()?, access)?;
    Ok(capture.with_report(report))
}
