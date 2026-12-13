//! A retained Operational point uses original source coverage; no source or recovery read is performed here.
use super::super::{
    CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, configured_log_rate_read, invalid,
};
use crate::collected_resource_analysis::CollectedConfiguredLogRateAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;
use culprit_mssql::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE;

pub fn configured_log_rates(capture: &EvidenceCapture) -> Result<CollectedConfiguredLogRateAnalysis> {
    let input = CapturedState::sources(capture, SnapshotDataset::Operational)?
        .into_iter()
        .find(|input| input.coverage.source == CONFIGURED_LOG_RATES_SOURCE)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let row = input.single_row()?;
    let point = row
        .map(|row| match &row.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::ConfiguredLogRateLimits(point),
            )) => Ok(point.as_ref().clone()),
            _ => Err(locate_error!(invalid())),
        })
        .transpose()?;
    let read = configured_log_rate_read(capture.source(), point)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let report = culprit_mssql::configured_log_rates::explain(&read, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedConfiguredLogRateAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
