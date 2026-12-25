//! Structural validation of a retained record. The selected reader authenticates
//! exact row bodies; this layer checks identity, membership and wire bounds.
use super::{DerivedCause, DerivedQuery, MAX_DERIVED_RECORD_BYTES, MAX_DERIVED_REFERENCES, MAX_DERIVED_SQL_BYTES};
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

pub fn valid_sql_payload(payload: &DefinitionPayload) -> bool {
    payload.is_valid()
        && match payload {
            DefinitionPayload::Available { text, .. } => text.len() <= MAX_DERIVED_SQL_BYTES,
            DefinitionPayload::Unavailable { .. } => true,
        }
}

/// A longer statement stays in the original row that is linked beside it, and what is saved says so. Refusing it would
/// cost every other finding and incident of the same analysis.
pub fn leave_long_sql_in_original(sql: &mut DefinitionPayload) {
    if matches!(sql, DefinitionPayload::Available { text, .. } if text.len() > MAX_DERIVED_SQL_BYTES) {
        *sql = DefinitionPayload::Unavailable { reason: PayloadUnavailable::KeptInOriginal };
    }
}

/// A measurement of the query history names a query and has no text of its own. A text belongs to it only with the row
/// that defines the query, out of the same capture.
pub fn has_its_definition(sql: &DefinitionPayload, evidence: &[DiagnosticEvidenceRef]) -> bool {
    let is_definition = |receipt: &&DiagnosticEvidenceRef| matches!(&receipt.native_key, NativeRecordIdentity::QueryDefinition(id) if id == &receipt.record_id);
    let defines = |measured: &DiagnosticEvidenceRef| {
        evidence.iter().filter(is_definition).any(|definition| definition.belongs_to(&measured.capture_ref()))
    };
    let mut measured = evidence.iter().filter(|receipt| matches!(receipt.native_key, NativeRecordIdentity::Runtime(_)));
    if matches!(sql, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }) {
        return measured.next().is_some();
    }
    measured.any(defines)
}

impl DerivedQuery {
    pub fn is_valid(&self) -> bool {
        self.identity.is_valid() && self.reference.is_valid() && valid_sql_payload(&self.sql)
    }
}

impl DerivedCause {
    pub fn is_valid(&self) -> bool {
        valid_prose(&self.summary) && !self.evidence.is_empty() && valid_receipts(&self.evidence)
    }
}

#[cfg(test)]
mod tests {
    use super::{DefinitionPayload, MAX_DERIVED_SQL_BYTES, PayloadUnavailable, leave_long_sql_in_original};

    #[test]
    fn a_statement_is_saved_up_to_64_kb_and_stays_in_its_original_above_that() {
        assert_eq!(MAX_DERIVED_SQL_BYTES, 65_536);
        let saved = |text: String| {
            let mut sql = DefinitionPayload::from_redacted_text(text.clone());
            leave_long_sql_in_original(&mut sql);
            assert!(super::valid_sql_payload(&sql));
            match sql {
                DefinitionPayload::Available { text: saved, .. } => {
                    assert_eq!(saved, text);
                    true
                }
                DefinitionPayload::Unavailable { reason } => {
                    assert_eq!(reason, PayloadUnavailable::KeptInOriginal);
                    false
                }
            }
        };
        assert!(saved("a".repeat(65_536)));
        assert!(!saved("a".repeat(65_537)));
        // Bytes count, not characters.
        assert!(saved("é".repeat(32_768)));
        assert!(!saved("é".repeat(32_769)));
        assert!(!saved("表".repeat(21_846)));
        let mut missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Encrypted };
        leave_long_sql_in_original(&mut missing);
        assert_eq!(missing, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Encrypted });
    }
}
