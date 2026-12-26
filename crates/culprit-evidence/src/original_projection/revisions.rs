//! Engine-neutral diagnostic revision collection from canonical exported streams and authenticated originals.

use crate::original_projection::{OriginalProjection, references::ReferencedRows};
use culprit_model::{OriginalDigest, Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    DiagnosticCaptureRef, ExportedRecord, RetainedRecord, TelemetryStream, batch_id,
    captured_snapshot::CapturedStreamRows,
};

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

/// Validate a standalone unverified JSONL diagnostic revision record before unpacking its payload.
pub fn imported_revision<Record: RetainedRecord, Revision>(
    row: ExportedRecord<Record>,
    extract: impl FnOnce(Record) -> Option<Box<Revision>>,
) -> Result<Box<Revision>> {
    if !row.capture.is_valid()
        || row.batch_id != batch_id(&row.capture.observation_id, TelemetryStream::OperationalSamples)?
        || !row.record_id.as_ref().is_some_and(OriginalDigest::is_valid)
        || !row.record.is_valid()
    {
        return Err(locate_error!(invalid()));
    }
    extract(row.record).ok_or_else(|| locate_error!(invalid()))
}

/// Bind sparse or out-of-order exported diagnostic revision records to their declared capture population.
pub fn bind_exported_revisions<'a, Record: RetainedRecord, Revision>(
    source: &Record::Source,
    original: &DiagnosticCaptureRef,
    declared_rows: u32,
    rows: &[(&'a ExportedRecord<Record>, u32)],
    read_complete: bool,
    extract: impl Fn(&ExportedRecord<Record>) -> Result<&Revision>,
) -> Result<ReferencedRows<'a, Revision>> {
    let population = CapturedStreamRows { stream: TelemetryStream::OperationalSamples, rows: declared_rows };
    ReferencedRows::from_exports(source, original, population, rows, read_complete, extract)
}

/// Bind an authenticated original projection's diagnostic revision records.
pub fn retained_revisions<'a, Record: RetainedRecord, Revision>(
    original: &'a OriginalProjection<'a, Record>,
    declared_rows: u32,
    extract: impl Fn(&ExportedRecord<Record>) -> Result<&Revision>,
) -> Result<ReferencedRows<'a, Revision>> {
    ReferencedRows::bind(original, TelemetryStream::OperationalSamples, declared_rows, extract)
}
