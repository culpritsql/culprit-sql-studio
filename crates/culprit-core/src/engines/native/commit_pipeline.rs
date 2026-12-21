//! Commit evidence uses the admitted owner for log samples and allocation increases.

use crate::{evidence::NativeProjection, telemetry::ActivityFrameEvidence};
use culprit_model::Result;
use culprit_mssql::resources::space::OperationalSpace;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, reports::commit_pipeline::CommitPipelineIncrease,
};

pub trait CommitLogIncreases<'a> {
    fn observe_capture(
        &mut self,
        original: &'a DiagnosticCaptureRef,
        context: &NativeReadContext,
        read_complete: bool,
        projection: &'a NativeProjection<'a>,
        points: &'a [(DiagnosticEvidenceRef, &'a crate::Observation)],
    ) -> Result<()>;

    fn finish(self: Box<Self>, activity: &ActivityFrameEvidence<'_>) -> Result<Vec<CommitPipelineIncrease>>;
}

pub trait NativeCommitPipeline: Send + Sync {
    fn is_log_space(&self, _point: &OperationalSpace) -> bool {
        false
    }

    /// The report owns this accumulator. Its borrowed captures live only as long as the input frame.
    fn log_increases<'a>(
        &self,
        _context: &NativeReadContext,
        _observed_at: &str,
    ) -> Option<Box<dyn CommitLogIncreases<'a> + 'a>> {
        None
    }
}

impl NativeCommitPipeline for super::Portable {}
