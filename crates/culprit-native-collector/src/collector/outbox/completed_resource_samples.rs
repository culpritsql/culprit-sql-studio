//! The existing canonical worker authenticates one selected `TelemetryStream::ResourceSamples` capture and its saved connection.

use super::{
    OutboxDelivery,
    completed_capture::{CaptureLookup, CaptureRoute, CompletedCapture, CompletedCaptureBudget, CompletedCaptureRead},
};
use culprit_core::telemetry::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::{Result, limits::OperationHandle};
use culprit_protocol::captured_snapshot::{CapturedSnapshotPosition, VerifiedSnapshotRead};
use culprit_protocol::collector_fleet::DiagnosticAttemptReceipt;
use tokio_util::sync::CancellationToken;
#[derive(Debug)]
pub struct CompletedResourceSamples {
    completed: CompletedCapture,
}
impl CompletedResourceSamples {
    pub fn connection(&self) -> &str {
        &self.completed.connection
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
    /// The whole history that a server keeps itself, in the rows of its engine.
    pub fn into_history_read(self) -> Result<CapturedHistoryRead> {
        if self.completed.records.len() != self.completed.row_ordinals.len() {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let positions = self
            .completed
            .records
            .iter()
            .zip(&self.completed.row_ordinals)
            .map(|(row, ordinal)| CapturedSnapshotPosition::from_export(row, *ordinal))
            .collect::<Result<Vec<_>>>()?;
        let observations = self
            .completed
            .records
            .into_iter()
            .map(|row| match row.record {
                TelemetryRecord::ResourceSample(ResourceSampleRecord::Engine(interval)) => Ok(interval),
                _ => Err(locate_error!(DeliveryProblem::UnsupportedSchema.error())),
            })
            .collect::<Result<Vec<_>>>()?;
        VerifiedSnapshotRead::captured(self.completed.source, self.completed.capture, positions, observations, true)
            .map(VerifiedSnapshotRead::into_read)
    }
}
impl OutboxDelivery {
    pub async fn with_completed_resource_samples<'a, T: Send + 'static>(
        &self,
        lookup: impl Into<CaptureLookup<'a>>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
        project: impl FnOnce(CompletedResourceSamples) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let read = CompletedCaptureRead::resource_samples(lookup.into(), budget, operation)?;
        self.with_completed_capture(
            read,
            worker_guard,
            Box::new(move |completed| project(CompletedResourceSamples { completed })),
        )
        .await
    }
    /// Require the exact saved generation and receipt under the original whole-action deadline and counters.
    pub async fn completed_resource_samples_for_route_until(
        &self,
        route: CaptureRoute<'_>,
        attempt: &DiagnosticAttemptReceipt,
        budget: CompletedCaptureBudget,
        cancellation: &CancellationToken,
        deadline: tokio::time::Instant,
    ) -> Result<CompletedResourceSamples> {
        let read = CompletedCaptureRead::resource_samples_attempt(attempt.clone(), budget, cancellation.clone())?
            .for_route_until(route, deadline)?;
        self.with_completed_capture(read, (), Box::new(|completed| Ok(CompletedResourceSamples { completed }))).await
    }
}
