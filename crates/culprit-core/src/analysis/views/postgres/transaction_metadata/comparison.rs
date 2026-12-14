//! Retained points supply cluster-shared counters only. Actor and xmin context stays in the exact answer.
use super::{CollectionDescription, Result, TelemetryRecord, invalid};
use culprit_model::locate_error;
use culprit_postgres_knowledge::transaction_metadata::SlruEndpoint;
use culprit_protocol::DiagnosticEvidenceRef;
use culprit_protocol::MAX_SYNTHESIS_CAPTURES as MAX_DERIVED_CAPTURES;

/// Pure borrowed input; the caller authenticates capture/receipt/EOF through its existing read owner.
/// This is not a capability token and cannot admit native work.
pub struct SlruOriginal<'a> {
    pub source: &'a CollectionDescription,
    pub reference: DiagnosticEvidenceRef,
    pub record: &'a TelemetryRecord,
    pub read_complete: bool,
}
impl SlruOriginal<'_> {
    fn point(&self) -> Result<SlruEndpoint<'_>> {
        self.reference.validate_canonical_record(self.source, self.record)?;
        let point = self
            .record
            .operational()
            .and_then(|row| row.transaction_metadata_point(self.source))
            .ok_or_else(|| locate_error!(invalid()))?;
        let context = self.source.source_read_context()?;
        let state = self.source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?.coverage_state()?;
        SlruEndpoint::new(&self.reference, context, &point.slrus, state, self.read_complete)
    }
}
pub(crate) fn endpoints<'a>(originals: &'a [SlruOriginal<'_>]) -> Result<Vec<SlruEndpoint<'a>>> {
    if originals.len() > MAX_DERIVED_CAPTURES {
        return Err(locate_error!(invalid()));
    }
    originals.iter().map(SlruOriginal::point).collect()
}
