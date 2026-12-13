//! Original resource intervals use the same canonical interpreter as local and saved reads.
use super::super::{
    CapturedManagedInstanceResourceRead, EvidenceCapture, ResourceSampleRecord, Result, SourceObservation,
    TelemetryRecord, invalid,
};
use crate::collected_resource_analysis::CollectedManagedInstanceResourceAnalysis;
use culprit_model::locate_error;
use culprit_protocol::captured_snapshot::CapturedSnapshotPosition;
use culprit_protocol::{DiagnosticCaptureRef, SampleHistoryHeader, TelemetryStream};
pub fn managed_instance_resources(capture: &EvidenceCapture) -> Result<CollectedManagedInstanceResourceAnalysis> {
    culprit_evidence::original_projection::references::validate_capture(capture)?;
    let SourceObservation::SampleHistory {
        header: SampleHistoryHeader::BoundedSource { .. },
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlManagedInstanceResourcesScope(history))),
    } = &capture.source().observation
    else {
        return Err(locate_error!(invalid()));
    };
    if capture.captured_rows(TelemetryStream::ResourceSamples) != Some(history.coverage.records) {
        return Err(locate_error!(invalid()));
    }
    let mut selected = capture
        .records()
        .iter()
        .filter(|record| record.row().record.stream() == TelemetryStream::ResourceSamples)
        .collect::<Vec<_>>();
    selected.sort_by_key(|record| record.row_ordinal());
    let mut positions = Vec::new();
    let mut observations = Vec::new();
    for record in selected {
        let reference = culprit_evidence::original_projection::references::from_record(capture, record)?;
        let TelemetryRecord::ResourceSample(ResourceSampleRecord::ManagedInstance(row)) = &record.row().record else {
            return Err(locate_error!(invalid()));
        };
        reference.validate_canonical_record(capture.source(), &record.row().record)?;
        positions.push(CapturedSnapshotPosition::from_export(record.row(), reference.row_ordinal)?);
        observations.push(row.as_ref().clone());
    }
    let read_complete =
        !capture.gaps().iter().any(|gap| gap.stream.is_none_or(|stream| stream == TelemetryStream::ResourceSamples));
    let read = CapturedManagedInstanceResourceRead::captured(
        capture.source().clone(),
        DiagnosticCaptureRef {
            capture: capture.capture().clone(),
            manifest_sha256: capture.capture_manifest_sha256().into(),
            source_scope_id: capture.source().captured_range()?.scope_id,
        },
        positions,
        observations,
        read_complete,
    )?;
    let report = culprit_core::analysis::managed_instance_resources::explain_captured(&read)?;
    Ok(CollectedManagedInstanceResourceAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
