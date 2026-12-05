//! Source-owned prerequisite references used to inherit a local capture binding.
use crate::{ReferenceCoverage, RetainedRecord};
use culprit_model::CaptureIdentity;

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
