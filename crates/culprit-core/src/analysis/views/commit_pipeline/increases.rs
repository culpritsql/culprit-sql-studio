//! Project the original cleanup, file and activity records for the native log owner.
use super::{
    ActivityFrameEvidence, CapturedOperationalRead, CommitPipelineReport, Original, SnapshotDataset, StorageRead,
    TelemetryRecord, invalid,
};
use culprit_model::{Result, locate_error};
use culprit_mssql::commit_evidence::increases::{LogCapture, LogSamples};

pub(super) fn record<'a>(
    mut capture: LogCapture<'_, 'a>,
    original: &'a Original<'a>,
    read: CapturedOperationalRead,
) -> Result<()> {
    let Some(header) = original.source.observation.snapshot().filter(|header| header.records > 0) else {
        return Ok(());
    };
    match header.dataset {
        SnapshotDataset::Cleanup => {
            for row in &original.rows {
                let TelemetryRecord::Operational(point) = row.record else { return Err(locate_error!(invalid())) };
                let Some(crate::facts::CleanupObservation::Horizon(horizon)) = point.body.cleanup_observation() else {
                    continue;
                };
                let coverage = read.source_coverage(&point.source).ok_or_else(|| locate_error!(invalid()))?;
                capture.cleanup(&row.reference, coverage, horizon);
            }
        }
        SnapshotDataset::Operational if capture.has_file_census(&header.sources) => {
            let storage = StorageRead::from_source(original.source, read.observations, read.read_complete)?;
            if let Some(census) = storage.file_census() {
                capture.file_census(&census);
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn append(
    originals: &[Original<'_>],
    report: &mut CommitPipelineReport,
    samples: &LogSamples<'_>,
) -> Result<()> {
    let mut increases = samples.increases();
    for original in originals {
        let Some(native) = original.source.observation.activity() else { continue };
        let Some(mut pending) =
            increases.activity(native, original.read_complete, || original.source.activity_read_context())?
        else {
            continue;
        };
        let rows = original.activity_rows()?;
        let frame = ActivityFrameEvidence::new(original.source, &rows, original.read_complete)?;
        for row in rows {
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
