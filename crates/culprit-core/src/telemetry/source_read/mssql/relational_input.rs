//! One adverse request may ask about its independently observed current cached plan. The retained plan
//! never becomes that request's execution, runtime values or a harmful-reuse verdict.

use super::TelemetryRecord;
use crate::telemetry::source_read::{answer::response::SourceReadResponse, invalid};
use crate::telemetry::{
    CollectionDescription, ExportedRecord, ObjectDefinitionFact, SourceReadFocus, SourceReadPrerequisite,
    SourceReadQuestion,
};
use culprit_model::error::Result;
use culprit_mssql::plan_cache::definitions::scope::retained_plan_proofs_match;
use culprit_mssql::source_read::relational_input::RelationalInputAnswer;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

impl SourceReadFocus {
    /// Every row and all EOF/receipt bytes are authenticated by the existing canonical reader before this call.
    pub fn relational_input_answer(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<RelationalInputAnswer> {
        let result = self.read_result(
            SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
            original_source,
            original,
            source,
            capture,
            rows,
        )?;
        result.relational_input(self)
    }
}

impl SourceReadResponse<'_> {
    pub(super) fn relational_input(self, focus: &SourceReadFocus) -> Result<RelationalInputAnswer> {
        let SourceReadPrerequisite::Mssql(proof) = &focus.prerequisite else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let selected = match self.rows.optional_record()? {
            Some(culprit_protocol::DiagnosticOriginalRow {
                reference: receipt,
                record: TelemetryRecord::ObjectDefinition(definition),
            }) => {
                let ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlRetainedPlan(retained),
                )) = &definition.fact
                else {
                    return Err(culprit_model::locate_error!(invalid()));
                };
                if !retained_plan_proofs_match(retained, self.rows.source()) {
                    return Err(culprit_model::locate_error!(invalid()));
                }
                Some((receipt, retained.as_ref()))
            }
            None => None,
            _ => return Err(culprit_model::locate_error!(invalid())),
        };
        RelationalInputAnswer::from_retained(self.receipts, proof, selected)
    }
}

#[cfg(test)]
mod tests;
