//! A report that only one engine has, from an authenticated capture and without the scan it came from.
use super::{CapturedState, EvidenceCapture, Result};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::operational_reports::SingleSource;
use crate::{EngineReport, EngineReportKind};
use culprit_model::{Roster, error_detail::DeliveryProblem};

pub fn engine_report_in(
    capture: &EvidenceCapture,
    roster: &Roster,
    kind: EngineReportKind,
) -> Result<CollectedResourceAnalysis<EngineReport>> {
    let saved = kind.saved().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let original = CapturedState::database_original(capture, saved.dataset)?;
    let owner = roster.require(&capture.source().target.engine())?;
    let report = SingleSource::original(&original, owner, roster)?.engine_report(kind)?;
    Ok(capture.with_report(report))
}
