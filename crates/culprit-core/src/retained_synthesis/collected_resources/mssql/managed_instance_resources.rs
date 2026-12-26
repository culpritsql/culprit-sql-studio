//! A resource history has one bounded native stream, independent of current pressure.
use super::super::{EvidenceCapture, ResourceSampleRecord, Result, TelemetryRecord, invalid, remap_integrity};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use culprit_evidence::original_projection::references::{ReferencedRows, validate_capture};
use culprit_model::locate_error;
use culprit_mssql::resources::managed_instance;
use culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport;
use culprit_protocol::TelemetryStream;

pub fn managed_instance_resources_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<Box<ManagedInstanceResourceReport>>> {
    roster.require(&capture.source().target.engine())?;
    super::super::admit_selected(capture, roster)?;
    managed_instance_resources(capture)
}

pub fn managed_instance_resources(
    capture: &EvidenceCapture,
) -> Result<CollectedResourceAnalysis<Box<ManagedInstanceResourceReport>>> {
    validate_capture(capture)?;
    let original = capture.verified_original()?;
    let history = managed_instance::recorded_history(original.source())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    if original.selected_streams().count() != 1 {
        return Err(locate_error!(invalid()));
    }
    let rows = ReferencedRows::bind(&original, TelemetryStream::ResourceSamples, history.coverage.records, |row| {
        let TelemetryRecord::ResourceSample(ResourceSampleRecord::ManagedInstance(sample)) = &row.record else {
            return Err(locate_error!(invalid()));
        };
        Ok(sample.as_ref())
    })?;
    if rows.entries().len() != original.records().len() {
        return Err(locate_error!(invalid()));
    }
    let intervals = history.intervals(rows.entries().iter().map(|(row, _)| *row), rows.is_read_complete())?;
    Ok(capture.with_report(Box::new(intervals.explain())))
}
