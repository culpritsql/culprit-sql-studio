//! An original local history read has neither warehouse publication authority nor a live database owner.

use super::{
    OutboxDelivery,
    completed_capture::{CaptureLookup, CompletedCapture, CompletedCaptureBudget, CompletedCaptureRead},
};
use culprit_core::telemetry::*;
use culprit_model::{Result, limits::OperationHandle};
use culprit_protocol::{DiagnosticCaptureRef, ReferenceCoverage, TelemetryStream};

/// Closed native-history selection; this changes retained analysis rows, never artifact authentication.
#[derive(Clone, Copy, Debug)]
pub enum QueryHistoryReadKind {
    Runtime,
    Waits,
}
impl QueryHistoryReadKind {
    pub(super) fn retains(self, stream: TelemetryStream) -> bool {
        match self {
            Self::Runtime => matches!(stream, TelemetryStream::QueryRuntime | TelemetryStream::QueryDefinitions),
            Self::Waits => stream == TelemetryStream::QueryWaits,
        }
    }
}

/// Canonical native-history originals. Only the serialized Outbox verifier may construct this value.
/// Every original artifact is verified once; retained definitions never upgrade unresolved runtime receipts.
#[derive(Debug)]
pub struct CompletedQueryHistory {
    completed: CompletedCapture,
}
impl CompletedQueryHistory {
    pub fn connection(&self) -> &str {
        &self.completed.connection
    }

    pub fn source(&self) -> &CollectionDescription {
        &self.completed.source
    }
    pub fn capture(&self) -> &DiagnosticCaptureRef {
        &self.completed.capture
    }
    pub fn records(&self) -> &[ExportedRecord] {
        &self.completed.records
    }
    pub fn row_ordinals(&self) -> &[u32] {
        &self.completed.row_ordinals
    }
    pub fn captured_rows(&self, stream: TelemetryStream) -> Option<u32> {
        self.completed.streams.iter().find(|selected| selected.stream == stream).map(|selected| selected.rows)
    }
    pub fn reference_coverage(&self) -> &ReferenceCoverage {
        &self.completed.references
    }
    /// Collector acquisition clocks, independent of the original native history interval.
    pub fn collected_from(&self) -> &str {
        &self.completed.collected_from
    }
    pub fn collected_until(&self) -> &str {
        &self.completed.collected_until
    }
    pub fn bytes_read(&self) -> u64 {
        self.completed.bytes_read
    }
    /// Each body keeps its original zero-based position in the verified file.
    pub fn into_rows(self) -> impl Iterator<Item = (ExportedRecord, u32)> {
        self.completed.records.into_iter().zip(self.completed.row_ordinals)
    }
}

impl OutboxDelivery {
    /// Lookup, queue and verification share the caller's original operation deadline. The journal supplies the
    /// actual receipt; a guessed capture ID cannot change its connection, original manifest or native scope.
    /// The lifetime guard stays with that worker until exclusive Files access has ended.
    pub async fn with_completed_query_history<'a, T: Send + 'static>(
        &self,
        lookup: impl Into<CaptureLookup<'a>>,
        selection: QueryHistoryReadKind,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
        project: impl FnOnce(CompletedQueryHistory) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let read = CompletedCaptureRead::query_history(lookup.into(), selection, budget, operation)?;
        self.with_completed_capture(
            read,
            worker_guard,
            Box::new(move |completed| project(CompletedQueryHistory { completed })),
        )
        .await
    }
}

#[cfg(test)]
mod tests;
