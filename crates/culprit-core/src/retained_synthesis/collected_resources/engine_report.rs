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
    let access = RetainedAccess::resolve(roster, source.target.engine())?;
    // A capture of something else may be perfectly valid. Nobody opens its rows to find that out.
    if let Some(history) = kind.history() {
        history.accepts(&source.target)?;
        source.observation.samples().ok_or_else(unsupported)?;
        validate_capture(capture)?;
        let report = explain_original_history(kind, &capture.verified_original()?, access)?;
        return Ok(capture.with_report(report));
    }
    let dataset = source.observation.snapshot().ok_or_else(unsupported)?.dataset;
    kind.saved().ok_or_else(unsupported)?.accepts(&source.target, &dataset)?;
    require_dataset(capture, dataset)?;
    let report = explain_original(kind, &capture.verified_original()?, access)?;
    Ok(capture.with_report(report))
}
