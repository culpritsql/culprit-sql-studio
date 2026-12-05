//! Source-owned prerequisite references used to inherit a local capture binding.
use crate::{
    CaptureFileDomain, CollectionReadFields, ReferenceCoverage, RetainedRecord, SourceShutdown, TelemetryStream,
};
use async_trait::async_trait;
use culprit_model::{CaptureIdentity, Result};

pub trait CapturePrerequisites {
    fn visit_capture_prerequisites(&self, visit: &mut dyn FnMut(&CaptureIdentity));
}

/// Bounded cross-record references tracked in a single capture.
pub trait RecordReferences<Row> {
    fn accepts(&self, row: &Row) -> bool;
    fn record(&mut self, row: &Row);
}

pub trait CaptureReferences<Row: RetainedRecord>: RecordReferences<Row> + Default {
    fn accepts_page(&self, rows: &[Row]) -> bool;
    fn coverage(&self, complete: bool, source: Option<&Row::Source>) -> ReferenceCoverage;
}

/// The row writer retains the source's native types and chooses only its declared source streams.
pub trait CaptureReadDomain:
    CaptureFileDomain<
        Request: Clone + Send + Sync + 'static,
        Investigation: Send + 'static,
        Description: Send + 'static,
        Row: Send + 'static,
        ReadMetrics: Send + 'static,
        Completion: Send + 'static,
    > + Sized
    + 'static
{
    type Session: CaptureSource<Self> + ?Sized;
    type Intent: Sync;
    type References: CaptureReferences<Self::Row> + Send + 'static;

    fn investigation(intent: &Self::Intent, request: &Self::Request) -> Result<Self::Investigation>;
    fn has_unconfirmed_work(metrics: &Self::ReadMetrics) -> bool;
    fn source_streams(request: &Self::Request) -> &'static [TelemetryStream];
    fn completion_verified(completion: &Self::Completion) -> bool;
}

/// Reads on the same admitted session. File framing and scheduling stay outside the source.
#[async_trait]
pub trait CaptureSource<D: CaptureReadDomain>: Send {
    async fn describe(&mut self) -> Result<D::Description>;
    async fn read_page(
        &mut self,
        stream: TelemetryStream,
        cursor: Option<&str>,
    ) -> Result<CollectionReadFields<D::Row, String>>;
    async fn finish(&mut self) -> Result<D::Completion>;
    async fn close(&mut self) -> SourceShutdown;
    fn read_metrics(&self) -> Option<D::ReadMetrics>;
    fn query_count(&self) -> u32;
}
