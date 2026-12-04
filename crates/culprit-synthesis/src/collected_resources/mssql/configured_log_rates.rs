//! A retained Operational point uses original source coverage; no source or recovery read is performed here.
use super::super::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedConfiguredLogRateAnalysis;
use culprit_core::evidence::EvidenceCapture;
use culprit_model::locate_error;

pub fn configured_log_rates(capture: &EvidenceCapture) -> Result<CollectedConfiguredLogRateAnalysis> {
    let input = CapturedState::sources(capture, SnapshotDataset::Operational)?
        .into_iter()
        .find(|input| input.coverage.source == CONFIGURED_LOG_RATES_SOURCE)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let row = input.single_row()?;
    let point = row
        .map(|row| match &row.body {
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::ConfiguredLogRateLimits(point),
            )) => Ok(point.as_ref().clone()),
            _ => Err(locate_error!(invalid())),
        })
        .transpose()?;
    let read = ConfiguredLogRateRead::from_source(capture.source(), point)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let report = culprit_checks::configured_log_rates::explain(&read, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedConfiguredLogRateAnalysis {
        context: crate::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
