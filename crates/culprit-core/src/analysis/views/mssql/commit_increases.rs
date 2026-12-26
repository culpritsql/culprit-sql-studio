//! Bind measured SQL Server cleanup, file and idle activity samples to their own original receipts.
use crate::{
    CommitLogIncreases,
    evidence::NativeProjection,
    facts::{EngineFact, MssqlFact},
    telemetry::{ActivityFrameEvidence, SnapshotDataset, StorageRead},
};
use culprit_model::{Result, error_detail::CollectionStop, locate_error};
use culprit_mssql::commit_evidence::increases::{LogCapture, LogSamples};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, reports::commit_pipeline::CommitPipelineIncrease,
};

struct MssqlLogIncreases<'a>(LogSamples<'a>);

pub(crate) fn new_collector<'a>(
    context: &NativeReadContext,
    observed_at: &str,
) -> Option<Box<dyn CommitLogIncreases<'a> + 'a>> {
    LogSamples::new(context, observed_at)
        .map(|samples| Box::new(MssqlLogIncreases(samples)) as Box<dyn CommitLogIncreases<'a> + 'a>)
}

impl<'a> CommitLogIncreases<'a> for MssqlLogIncreases<'a> {
    fn observe_capture(
        &mut self,
        original: &'a DiagnosticCaptureRef,
        context: &NativeReadContext,
        read_complete: bool,
        projection: &'a NativeProjection<'a>,
        points: &'a [(DiagnosticEvidenceRef, &'a crate::Observation)],
    ) -> Result<()> {
        if let Some(capture) = self.0.capture(original, context, read_complete) {
            record(capture, projection, points)?;
        }
        Ok(())
    }

    fn finish(self: Box<Self>, activity: &ActivityFrameEvidence<'_>) -> Result<Vec<CommitPipelineIncrease>> {
        Ok(self.0.increases(activity)?.collect())
    }
}

fn record<'a>(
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
                let Some(EngineFact::Mssql(MssqlFact::MssqlCleanupHorizon(horizon))) = point.body.engine_fact() else {
                    continue;
                };
                if point.cleanup_finding().is_none() {
                    continue;
                }
                let coverage = header
                    .sources
                    .iter()
                    .find(|row| row.source == point.source)
                    .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
                capture.cleanup(reference, coverage, horizon);
            }
        }
        SnapshotDataset::Operational if capture.has_file_census(&header.sources) => {
            let observations = points.iter().map(|(_, point)| *point);
            let storage = StorageRead::from_source(source, observations, original.is_read_complete())?;
            if let Some(census) = storage.file_census() {
                capture.file_census(&census);
            }
        }
        _ => {}
    }
    Ok(())
}
