use super::EvidenceDomain;
use crate::delivery::{evidence::RowReceipt, recovery::CommittedRange};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::{
    DecodedProjection as Decoded, EXPORT_FORMAT_VERSION, EvidenceGapReason, ExportedRecord, REPRESENTATION_VERSION,
    TelemetryStream,
};
use serde_json::{Map, Value};

/// Whether this is the row that the manifest has here, in a form that this reader knows.
pub(super) fn check_header<D: EvidenceDomain>(
    range: &CommittedRange<D>,
    values: &Map<String, Value>,
    expected: &RowReceipt,
) -> Result<()> {
    if text(values, "BatchId")? != expected.key.batch_id
        || optional_text(values, "RecordId")? != expected.record_id.as_deref()
        || values.get("RowOrdinal").and_then(Value::as_u64) != Some(u64::from(expected.key.row_ordinal))
        || values.get("ReferencesComplete").and_then(Value::as_bool)
            != Some(range.manifest().reference_coverage.complete)
        || text(values, "NativePayloadDigest")? != expected.payload_digest
    {
        return Err(locate_error!(invalid()));
    }
    if values.get("FormatVersion").and_then(Value::as_u64) != Some(u64::from(EXPORT_FORMAT_VERSION))
        || values.get("RepresentationVersion").and_then(Value::as_u64) != Some(u64::from(REPRESENTATION_VERSION))
    {
        return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error(), "evidence.projected_record.versions"));
    }
    Ok(())
}

#[doc(hidden)]
pub fn record<D: EvidenceDomain>(
    range: &CommittedRange<D>,
    stream: TelemetryStream,
    values: &Map<String, Value>,
    expected: &RowReceipt,
) -> Result<Decoded<ExportedRecord<D::Row>>> {
    check_header(range, values, expected)?;
    let record = match D::decode(&range.manifest().source, stream, values)? {
        Decoded::Record(record) => *record,
        Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
    };
    let row = ExportedRecord::new(&range.manifest().source, &range.manifest().capture, record)?;
    if RowReceipt::from_export(&row, expected.key.row_ordinal)? != *expected {
        // Projection proof was checked first. A native precision/representation unavailable in that projection
        // requires the private native payload, rather than inventing an exact row from its rounded values.
        return Ok(Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired));
    }
    Ok(Decoded::Record(Box::new(row)))
}

fn text<'a>(values: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    values.get(key).and_then(Value::as_str).ok_or_else(|| locate_error!(invalid()))
}
fn optional_text<'a>(values: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>> {
    match values.get(key) {
        Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        _ => Err(locate_error!(invalid())),
    }
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
