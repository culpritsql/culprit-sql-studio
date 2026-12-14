//! Bind measured cleanup, file and idle activity samples to their own original receipts.
use super::{ActivityFrameEvidence, CommitPipelineReport, NativeProjection, SnapshotDataset, StorageRead, invalid};
use culprit_model::{Result, locate_error};
use culprit_mssql::commit_evidence::increases::{LogCapture, LogSamples};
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

pub(super) fn append(
    frame: &ActivityFrameEvidence<'_>,
    report: &mut CommitPipelineReport,
    samples: &LogSamples<'_>,
) -> Result<()> {
    let mut increases = samples.increases();
    if let Some(mut pending) =
        increases.activity(frame.native(), frame.read_complete(), || Ok(frame.context().clone()))?
    {
        for row in frame.rows() {
            pending.observe(
                row.observation,
                row.reference.ok_or_else(|| locate_error!(invalid()))?,
                frame.has_session_generation_authority(&row.observation.key.session),
            );
        }
    }
    culprit_checks::views::commit_pipeline::record_increases(report, increases.finish());
    Ok(())
}
