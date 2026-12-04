//! A retained closure and its exact original participant are authenticated under one local read owner.
use super::{
    Files, OutboxDelivery,
    completed_capture::{CaptureLookup, CompletedCapture, CompletedCaptureBudget, CompletedCaptureRead, ReadRequest},
};
use culprit_core::telemetry::*;
use culprit_model::locate_error;
use culprit_model::{Result, limits::OperationHandle};

/// Only the canonical Outbox worker constructs these original Activity bytes and positions.
#[derive(Debug)]
pub struct CompletedActivity {
    completed: CompletedCapture,
    references: Vec<DiagnosticEvidenceRef>,
}
impl CompletedActivity {
    fn from_completed(completed: CompletedCapture) -> Result<Self> {
        if completed.records.len() != completed.row_ordinals.len() || completed.source.observation.activity().is_none()
        {
            return Err(locate_error!(invalid()));
        }
        let references = completed
            .records
            .iter()
            .zip(&completed.row_ordinals)
            .map(|(row, ordinal)| {
                if !matches!(row.record, TelemetryRecord::Activity(_)) {
                    return Err(locate_error!(invalid()));
                }
                DiagnosticEvidenceRef::from_export(&completed.source, &completed.capture.manifest_sha256, row, *ordinal)
            })
            .collect::<Result<Vec<_>>>()?;
        let read = Self { completed, references };
        read.frame()?;
        Ok(read)
    }
    pub fn source(&self) -> &CollectionDescription {
        &self.completed.source
    }
    pub fn capture(&self) -> &DiagnosticCaptureRef {
        &self.completed.capture
    }
    pub fn connection(&self) -> &str {
        &self.completed.connection
    }
    pub fn records(&self) -> &[ExportedRecord] {
        &self.completed.records
    }
    pub fn row_ordinals(&self) -> &[u32] {
        &self.completed.row_ordinals
    }
    pub fn references(&self) -> &[DiagnosticEvidenceRef] {
        &self.references
    }
    pub fn into_rows(self) -> Vec<super::DiagnosticInputRow> {
        self.completed
            .records
            .into_iter()
            .zip(self.references)
            .map(|(row, reference)| super::DiagnosticInputRow { row, reference })
            .collect()
    }
    pub fn collected_from(&self) -> &str {
        &self.completed.collected_from
    }
    pub fn collected_until(&self) -> &str {
        &self.completed.collected_until
    }
    pub fn bytes_read(&self) -> u64 {
        self.completed.bytes_read
    }
    pub fn frame(&self) -> Result<ActivityFrameEvidence<'_>> {
        let rows = self
            .completed
            .records
            .iter()
            .zip(&self.references)
            .map(|(row, reference)| {
                let TelemetryRecord::Activity(observation) = &row.record else {
                    return Err(locate_error!(invalid()));
                };
                Ok(ActivityFrameRow { observation, reference: Some(reference) })
            })
            .collect::<Result<Vec<_>>>()?;
        ActivityFrameEvidence::new(self.source(), &rows, true)
    }
}

/// Both inputs retain their own source, counts, native clocks and receipts. The outer bytes/deadline are cumulative.
#[derive(Debug)]
pub struct CompletedBlocking {
    original: CompletedActivity,
    followup: CompletedActivity,
    bytes_read: u64,
}
impl CompletedBlocking {
    fn new(original: CompletedActivity, followup: CompletedActivity, bytes_read: u64) -> Result<Self> {
        let Some(result) = followup.source().observation.activity_blocking_result() else {
            return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
        };
        if original.capture() == followup.capture()
            || original.capture() != &result.focus.parent.capture_ref()
            || original.connection() != followup.connection()
        {
            return Err(locate_error!(invalid()));
        }
        if !original.frame()?.has_session_generation_authority(&result.focus.original.key.session) {
            return Err(locate_error!(CollectionStop::SourceChanged.error()));
        }
        let row = original
            .records()
            .iter()
            .zip(original.references())
            .find(|(_, reference)| **reference == result.focus.parent)
            .map(|(row, _)| row)
            .ok_or_else(|| locate_error!(invalid()))?;
        let TelemetryRecord::Activity(observation) = &row.record else {
            return Err(locate_error!(invalid()));
        };
        if !result.focus.matches_parent(original.source(), observation, &result.focus.parent)
            || !if let Some((_, result)) = followup.source().observation.focused_blocking_result() {
                result.accepts_frame(&followup.frame()?)
            } else if let Some((_, _, result)) = followup.source().observation.metadata_lock_context() {
                result.accepts_frame(&followup.frame()?)
            } else {
                false
            }
        {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { original, followup, bytes_read })
    }
    pub fn original(&self) -> &CompletedActivity {
        &self.original
    }
    pub fn followup(&self) -> &CompletedActivity {
        &self.followup
    }
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
    pub fn into_inputs(self) -> (CompletedActivity, CompletedActivity) {
        (self.original, self.followup)
    }
}

impl OutboxDelivery {
    /// One Activity capture uses the same canonical worker, journal binding and final cancellation check.
    pub async fn with_completed_activity<'a, T: Send + 'static>(
        &self,
        lookup: impl Into<CaptureLookup<'a>>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
        project: impl FnOnce(CompletedActivity) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let read = CompletedCaptureRead::activity_lookup(lookup.into(), budget, operation)?;
        self.with_capture_worker(read, worker_guard, move |files, read| {
            project(CompletedActivity::from_completed(files.completed_capture(read)?)?)
        })
        .await
    }

    /// No new worker or verifier: both exact captures share the existing lock, cancellation and cumulative budget.
    pub async fn with_completed_blocking<'a, T: Send + 'static>(
        &self,
        lookup: impl Into<CaptureLookup<'a>>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
        project: impl FnOnce(CompletedBlocking) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.read_blocking(lookup.into(), budget, operation, worker_guard, None, project).await
    }

    pub async fn with_completed_blocking_in<'a, T: Send + 'static>(
        &self,
        lookup: impl Into<CaptureLookup<'a>>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
        engine: culprit_model::ResolvedEngine,
        project: impl FnOnce(CompletedBlocking) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.read_blocking(lookup.into(), budget, operation, worker_guard, Some(engine), project).await
    }

    async fn read_blocking<T: Send + 'static>(
        &self,
        lookup: CaptureLookup<'_>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
        engine: Option<culprit_model::ResolvedEngine>,
        project: impl FnOnce(CompletedBlocking) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let read = CompletedCaptureRead::activity_lookup(lookup, budget, operation)?;
        self.with_capture_worker(read, worker_guard, move |files, read| {
            if read.is_owned() || engine.is_some() {
                return project(files.scoped_blocking(read, engine)?);
            }
            let followup = CompletedActivity::from_completed(files.completed_capture(read)?)?;
            let Some(result) = followup.source().observation.activity_blocking_result() else {
                return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
            };
            let parent = result.focus.parent.capture_ref();
            read.select_activity_reference(parent)?;
            let original = CompletedActivity::from_completed(files.completed_capture(read)?)?;
            project(CompletedBlocking::new(original, followup, read.bytes_read)?)
        })
        .await
    }
}

impl Files {
    fn scoped_blocking(
        &mut self,
        read: &mut CompletedCaptureRead,
        engine: Option<culprit_model::ResolvedEngine>,
    ) -> Result<CompletedBlocking> {
        let (followup, followup_manifest) = self.authenticate_completed_capture(read)?;
        read.select_activity_reference(parent_reference(&followup_manifest)?)?;
        let (original, original_manifest) = self.authenticate_completed_capture(read)?;

        if let Some(engine) = engine {
            let access = culprit_core::EngineAccess::admitted(engine);
            for manifest in [&followup_manifest, &original_manifest] {
                let source = manifest.manifest.description.as_ref().ok_or_else(invalid)?;
                access.require_owner(source.target.engine())?;
            }
        }

        // Verify both seals before listing either body. Consume the same manifest bytes so their
        // verification stays inside the cumulative budget and each manifest is charged only once.
        let parent_request = std::mem::replace(
            &mut read.request,
            ReadRequest::ActivityLookup { observation_id: followup.identity.observation_id.clone() },
        );
        let followup = self.read_completed_payload(&followup, Some(followup_manifest), read)?;
        read.request = parent_request;
        let original = self.read_completed_payload(&original, Some(original_manifest), read)?;
        CompletedBlocking::new(
            CompletedActivity::from_completed(original)?,
            CompletedActivity::from_completed(followup)?,
            read.bytes_read,
        )
    }
}

pub(super) fn parent_reference(manifest: &super::artifacts::AuthenticatedManifest) -> Result<DiagnosticCaptureRef> {
    manifest
        .manifest
        .description
        .as_ref()
        .and_then(|source| source.observation.activity_blocking_result())
        .map(|result| result.focus.parent.capture_ref())
        .ok_or_else(|| locate_error!(DeliveryProblem::UnsupportedSchema.error()))
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
