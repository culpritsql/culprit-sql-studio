//! Structural validation of a retained record. The selected reader authenticates
//! exact row bodies; this layer checks identity, membership and wire bounds.
use super::{MAX_DERIVED_RECORD_BYTES, MAX_DERIVED_REFERENCES, MAX_DERIVED_SQL_BYTES};
use crate::{DiagnosticEvidenceRef, NativeRecordIdentity};
use culprit_model::{
    derived_diagnosis::DerivedDisplayContext,
    plan::{DefinitionPayload, PayloadUnavailable},
    serialization::json_size,
    valid_digest,
};
use serde::Serialize;

/// An empty list denotes a capture-wide answer. A row-specific answer must
/// additionally require a nonempty list at its own boundary.
pub fn valid_receipts(receipts: &[DiagnosticEvidenceRef]) -> bool {
    receipts.len() <= MAX_DERIVED_REFERENCES && DiagnosticEvidenceRef::are_distinct(receipts)
}

pub fn valid_context(analysis_id: &str, display: &DerivedDisplayContext) -> bool {
    valid_digest(analysis_id) && display.is_valid()
}

pub fn within_record_limit(row: &impl Serialize) -> bool {
    json_size(row, MAX_DERIVED_RECORD_BYTES).is_ok()
}

pub fn valid_prose(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_DERIVED_SQL_BYTES
}

/// A measurement of the query history names a query and has no text of its own. A text belongs to it only with the row
/// that defines the query, out of the same read.
pub fn has_its_definition(sql: &DefinitionPayload, evidence: &[DiagnosticEvidenceRef]) -> bool {
    let is_definition = |receipt: &&DiagnosticEvidenceRef| matches!(&receipt.native_key, NativeRecordIdentity::QueryDefinition(id) if id == &receipt.record_id);
    let defines = |measured: &DiagnosticEvidenceRef| {
        evidence.iter().filter(is_definition).any(|definition| definition.is_of_the_read_of(measured))
    };
    let mut measured = evidence.iter().filter(|receipt| matches!(receipt.native_key, NativeRecordIdentity::Runtime(_)));
    if matches!(sql, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }) {
        return measured.next().is_some();
    }
    measured.any(defines)
}
