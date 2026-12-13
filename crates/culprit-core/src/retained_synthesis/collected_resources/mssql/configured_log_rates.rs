//! A retained Operational point uses original source coverage; no source or recovery read is performed here.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset, configured_log_rate_read};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;
use culprit_mssql::configured_log_rates::ConfiguredLogRateReport;
use culprit_mssql::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE;

pub fn configured_log_rates(
    capture: &EvidenceCapture,
) -> Result<CollectedResourceAnalysis<Box<ConfiguredLogRateReport>>> {
    let input = CapturedState::selected(capture, SnapshotDataset::Operational, CONFIGURED_LOG_RATES_SOURCE)?;
    let read = configured_log_rate_read(capture.source(), input.into_rows(), capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let report = culprit_mssql::configured_log_rates::explain(&read, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(capture.with_report(Box::new(report)))
}
