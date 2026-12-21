//! Qualify the original evidence for a diagnostic episode and supply its explanations.

use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::explanations::Explanation;
use culprit_model::Result;

pub trait RetainedJobContext<'a> {
    fn annotate(&self, original: &'a NativeProjection<'a>, position: usize, answer: &mut Explanation) -> Result<()>;
}

pub trait NativeIncidentReports: Send + Sync {
    /// Validate that a `SnapshotDataset::Native` row at `point` is well-formed for incident synthesis.
    fn validate_dataset(
        &self,
        _dataset: crate::telemetry::NativeDataset,
        _point: Option<&crate::Observation>,
    ) -> culprit_model::Result<()> {
        Ok(())
    }

    /// Explain a `SnapshotDataset::Native` incident observation selected at `position`.
    fn explain_dataset(
        &self,
        _dataset: crate::telemetry::NativeDataset,
        _original: &crate::evidence::NativeProjection<'_>,
        _position: usize,
        _engine: crate::retained_synthesis::RetainedAccess<'_>,
    ) -> Result<Explanation> {
        Ok(Explanation::default())
    }

    /// Index an engine-owned `SnapshotDataset::Jobs` capture for incident explanation annotation.
    fn job_context<'a>(
        &self,
        _original: &'a crate::evidence::NativeProjection<'a>,
    ) -> Option<Box<dyn RetainedJobContext<'a> + 'a>> {
        None
    }

    /// Limitation message to record when an answered `SourceReadAnswer`'s capture is absent from the incident bundle.
    fn missing_read_limitation(
        &self,
        _answer: &crate::telemetry::SourceReadAnswer,
    ) -> Option<culprit_model::i18n::Message> {
        None
    }

    /// Optional explanation and next step for one qualified, direct blocking edge.
    fn focused_lock_guidance(
        &self,
        _head: &culprit_model::ActivityKey,
        _wait_type: &str,
        _lock: &crate::blocking::LockWait,
    ) -> Option<(culprit_model::i18n::Message, culprit_model::i18n::Message)> {
        None
    }
}

impl NativeIncidentReports for super::Portable {}
