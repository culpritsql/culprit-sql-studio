//! A report that only one engine has, from an authenticated capture and without the scan it came from.
use super::{CapturedState, EvidenceCapture, Result};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::{RetainedAccess, operational_reports::explain_original};
use crate::{EngineReport, EngineReportKind};
use culprit_model::{Roster, error_detail::DeliveryProblem};

pub fn engine_report_in(
    capture: &EvidenceCapture,
    roster: &Roster,
    kind: EngineReportKind,
) -> Result<CollectedResourceAnalysis<EngineReport>> {
    let unsupported = || DeliveryProblem::UnsupportedSchema.error();
    let source = capture.source();
    let dataset = source.observation.snapshot().ok_or_else(unsupported)?.dataset;
    // A capture of something else may be perfectly valid. Nobody opens its rows to find that out.
    kind.saved().ok_or_else(unsupported)?.accepts(&source.target, &dataset)?;
    CapturedState::declared_snapshot(capture, dataset)?;
    let access = RetainedAccess::resolve(roster, source.target.engine())?;
    let report = explain_original(kind, &capture.verified_original()?, access)?;
    Ok(capture.with_report(report))
}
