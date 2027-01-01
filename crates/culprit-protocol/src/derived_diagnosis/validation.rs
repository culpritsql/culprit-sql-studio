//! Structural validation of a retained record. The selected reader authenticates
//! exact row bodies; this layer checks identity, membership and wire bounds.
use super::{MAX_DERIVED_RECORD_BYTES, MAX_DERIVED_REFERENCES, MAX_DERIVED_SQL_BYTES};
use crate::{DiagnosticEvidenceRef, NativeRecordIdentity as Key};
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

/// A measurement names a query and has no text of its own. A text belongs to it only with the row that defines the query.
/// A query history has that row in the same read. A server that only counts can list its texts in another one.
pub fn has_its_definition(sql: &DefinitionPayload, evidence: &[DiagnosticEvidenceRef]) -> bool {
    let is_defined = |measured: &DiagnosticEvidenceRef| match &measured.native_key {
        Key::Runtime(_) => evidence.iter().any(|row| {
            matches!(&row.native_key, Key::QueryDefinition(id) if id == &row.record_id)
                && row.is_of_the_read_of(measured)
        }),
        _ => evidence.iter().any(|row| row.native_key.defines_counted_statements() && row.origin == measured.origin),
    };
    if matches!(sql, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }) {
        return is_measured(evidence);
    }
    evidence.iter().filter(|row| measures(row)).any(is_defined)
}

/// Whether a row has the numbers of a statement.
pub fn is_measured(evidence: &[DiagnosticEvidenceRef]) -> bool {
    evidence.iter().any(measures)
}

fn measures(row: &DiagnosticEvidenceRef) -> bool {
    match &row.native_key {
        Key::Runtime(_) => true,
        key => matches!(key, Key::Operational { .. }) && !key.defines_counted_statements(),
    }
}
