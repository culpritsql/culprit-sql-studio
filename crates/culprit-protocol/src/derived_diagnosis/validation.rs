//! Structural validation of a retained record. The selected reader authenticates
//! exact row bodies; this layer checks identity, membership and wire bounds.
use super::{DerivedCause, DerivedQuery, MAX_DERIVED_RECORD_BYTES, MAX_DERIVED_REFERENCES, MAX_DERIVED_SQL_BYTES};
use crate::{DiagnosticEvidenceRef, IncidentDatabaseSelector, NativeRecordIdentity};
use culprit_model::{
    derived_diagnosis::DerivedDisplayContext,
    plan::{DefinitionPayload, PayloadUnavailable, json_size},
    valid_digest,
};
use serde::Serialize;
use std::collections::HashSet;

/// An empty list denotes a capture-wide answer. A row-specific answer must
/// additionally require a nonempty list at its own boundary.
pub fn valid_receipts(receipts: &[DiagnosticEvidenceRef]) -> bool {
    let mut unique = HashSet::new();
    receipts.len() <= MAX_DERIVED_REFERENCES
        && receipts.iter().all(|receipt| receipt.is_valid() && unique.insert(receipt))
}

pub fn valid_context(
    analysis_id: &str,
    database: Option<&IncidentDatabaseSelector>,
    display: &DerivedDisplayContext,
) -> bool {
    valid_digest(analysis_id) && database.is_none_or(IncidentDatabaseSelector::is_valid) && display.is_valid()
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

/// A runtime row carries identities only. The statement payload, if supplied,
/// belongs to one query-definition row from that exact capture.
pub fn valid_history_statement(sql: &DefinitionPayload, evidence: &[DiagnosticEvidenceRef]) -> bool {
    let Some((runtime, remaining)) = evidence.split_first() else { return false };
    if !matches!(runtime.native_key, NativeRecordIdentity::Runtime(_)) {
        return false;
    }
    match remaining {
        [] => matches!(sql, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }),
        [definition] => {
            definition.belongs_to(&runtime.capture_ref())
                && matches!(&definition.native_key,
                    NativeRecordIdentity::QueryDefinition(id) if id == &definition.record_id)
        }
        _ => false,
    }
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
