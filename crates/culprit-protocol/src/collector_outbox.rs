//! Source-owned prerequisite references used to inherit a local capture binding.
use crate::{CaptureFileDomain, ReferenceCoverage, RetainedRecord};
use culprit_model::{CaptureIdentity, Result};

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
pub trait CaptureReadDomain: CaptureFileDomain<Investigation: Send + 'static> {
    type Intent: Sync;
    type References: CaptureReferences<Self::Row> + Send + 'static;

    fn visit_capture_prerequisites(request: &Self::Request, visit: &mut dyn FnMut(&CaptureIdentity));
    fn investigation(intent: &Self::Intent, request: &Self::Request) -> Result<Self::Investigation>;
    fn has_unconfirmed_work(metrics: &Self::ReadMetrics) -> bool;
    fn completion_verified(completion: &Self::Completion) -> bool;
}
