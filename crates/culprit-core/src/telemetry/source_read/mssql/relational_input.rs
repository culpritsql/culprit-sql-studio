//! One adverse request may ask about its independently observed current cached plan. The retained plan
//! never becomes that request's execution, runtime values or a harmful-reuse verdict. The same goes for the plans of
//! the statements that an incident names.

use super::TelemetryRecord;
use crate::facts::{EngineFact, MssqlFact};
use crate::telemetry::source_read::{answer::response::SourceReadResponse, invalid};
use crate::telemetry::{ObjectDefinitionFact, SourceReadFocus, SourceReadPrerequisite};
use culprit_model::{Result, locate_error};
use culprit_mssql::plan_cache::definitions::{MssqlCachedDefinition, scope};
use culprit_mssql::source_read::relational_input::RelationalInputAnswer;
use culprit_mssql::source_read::statement_definitions::StatementDefinitionsAnswer;
use culprit_protocol::{DiagnosticEvidenceRef, DiagnosticOriginalRow};

/// The definition that `select` takes from the row. A row of another kind refuses the answer.
fn definition<'a, T>(
    row: DiagnosticOriginalRow<'a, TelemetryRecord>,
    select: impl Fn(&'a MssqlFact) -> Option<&'a T>,
) -> Result<(&'a DiagnosticEvidenceRef, &'a T)> {
    if let TelemetryRecord::ObjectDefinition(definition) = row.record
        && let ObjectDefinitionFact::Engine(EngineFact::Mssql(fact)) = &definition.fact
        && let Some(definition) = select(fact)
    {
        return Ok((row.reference, definition));
    }
    Err(locate_error!(invalid()))
}

impl<'a> SourceReadResponse<'a> {
    pub(super) fn definitions(
        &self,
    ) -> impl Iterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a MssqlCachedDefinition)>> + '_ {
        let select = |fact| scope::cached_definition(fact, self.rows.source());
        self.rows.verified().map(move |row| definition(row?, select))
    }

    pub(super) fn statement_definitions(self, focus: &SourceReadFocus) -> Result<StatementDefinitionsAnswer> {
        let SourceReadPrerequisite::Mssql(proof) = &focus.prerequisite else { return Err(locate_error!(invalid())) };
        let definitions = self.definitions().collect::<Vec<_>>();
        StatementDefinitionsAnswer::from_definitions(self.receipts, proof, definitions)
    }

    pub(super) fn relational_input(self, focus: &SourceReadFocus) -> Result<RelationalInputAnswer> {
        let SourceReadPrerequisite::Mssql(proof) = &focus.prerequisite else { return Err(locate_error!(invalid())) };
        let select = |fact| scope::retained_plan(fact, self.rows.source());
        let selected = self.rows.optional_record()?.map(|row| definition(row, select)).transpose()?;
        RelationalInputAnswer::from_retained(self.receipts, proof, selected)
    }
}

#[cfg(test)]
mod tests;
