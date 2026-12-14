//! Bind measured cleanup, file and idle activity samples to their own original receipts.
use super::{NativeProjection, SnapshotDataset, StorageRead, invalid};
use culprit_model::{Result, locate_error};
use culprit_mssql::commit_evidence::increases::LogCapture;
use culprit_protocol::DiagnosticEvidenceRef;

pub(super) fn record<'a>(
    mut capture: LogCapture<'_, 'a>,
    original: &'a NativeProjection<'a>,
    points: &'a [(DiagnosticEvidenceRef, &'a crate::Observation)],
) -> Result<()> {
    let source = original.source();
    let Some(header) = source.observation.snapshot().filter(|header| header.records > 0) else {
        return Ok(());
    };
    match header.dataset {
        SnapshotDataset::Cleanup => {
            for (reference, point) in points {
                let Some(crate::facts::CleanupObservation::Horizon(horizon)) = point.cleanup_point() else {
                    continue;
                };
                let coverage = header
                    .sources
                    .iter()
                    .find(|row| row.source == point.source)
                    .ok_or_else(|| locate_error!(invalid()))?;
                capture.cleanup(reference, coverage, horizon);
            }
        }
        SnapshotDataset::Operational if capture.has_file_census(&header.sources) => {
            let observations = points.iter().map(|(_, point)| (*point).clone()).collect();
            let storage = StorageRead::from_source(source, observations, original.is_read_complete())?;
            if let Some(census) = storage.file_census() {
                capture.file_census(&census);
            }
        }
        _ => {}
    }
    Ok(())
}
