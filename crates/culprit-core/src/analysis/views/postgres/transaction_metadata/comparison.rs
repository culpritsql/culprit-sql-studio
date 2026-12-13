//! Retained points supply cluster-shared counters only. Actor and xmin context stays in the exact answer.
use super::{CollectionDescription, Result, SourceReadExecutionScope, TelemetryRecord, invalid};
use culprit_model::locate_error;
use culprit_postgres_knowledge::transaction_metadata::SlruEndpoint;
use culprit_postgres_knowledge::transaction_metadata::{PostgresSlruChange, TransactionMetadataAnswer};
use culprit_protocol::DiagnosticEvidenceRef;
use culprit_protocol::MAX_SYNTHESIS_CAPTURES as MAX_DERIVED_CAPTURES;
use std::collections::BTreeSet;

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
        let TelemetryRecord::Operational(crate::Observation {
            body:
                crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                    crate::facts::PostgresFact::PostgresTransactionMetadata(point),
                )),
            ..
        }) = self.record
        else {
            return Err(locate_error!(invalid()));
        };
        if !crate::telemetry::transaction_metadata_fits_source(point, self.source) {
            return Err(locate_error!(invalid()));
        }
        let context = SourceReadExecutionScope::context_from_source(self.source)?;
        let state = self.source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?.coverage_state()?;
        SlruEndpoint::new(&self.reference, context, &point.slrus, state, self.read_complete)
    }
}
pub fn compare(answer: &TransactionMetadataAnswer, originals: &[SlruOriginal<'_>]) -> Result<Vec<PostgresSlruChange>> {
    if originals.len() > MAX_DERIVED_CAPTURES {
        return Err(locate_error!(invalid()));
    }
    let mut captures = BTreeSet::new();
    let mut points = Vec::new();
    for original in originals {
        if !captures.insert(original.reference.capture_ref().key()?) {
            return Err(locate_error!(invalid()));
        }
        points.push(original.point()?);
    }
    let current =
        answer.observation.as_ref().and_then(|reference| points.iter().find(|point| point.reference() == reference));
    if current.is_some_and(|point| !point.matches_source(&answer.result_context, answer.source_state)) {
        return Err(locate_error!(invalid()));
    }
    Ok(SlruEndpoint::compare(&points, current))
}
