//! What Culprit asks about every fact before it's read, stored, published or shared.
use crate::evidence::YugabyteFact;
use culprit_model::{DatabaseIdentity, GrammarProfile, MeasurementScope, NativeIdentity, Result, redact::HiddenValues};
use culprit_protocol::maintenance_progress::MaintenanceProgressSnapshot;
use culprit_protocol::{
    DefinitionContentKind, DefinitionFields, ObservedSourceId,
    declared_reads::RowsOfReads,
    redact::{FactShareDisposition, ShareRows},
    required_answers::{ReplacedPart, RequiredAnswers},
};

impl<Host: ShareRows, Focus, Row> RequiredAnswers<Host> for YugabyteFact<MaintenanceProgressSnapshot<Focus, Row>> {
    fn snapshot_slot(&self) -> Option<(Option<&'static str>, (&str, MeasurementScope))> {
        Some((None, self.singleton_envelope(|read| &read.source)?))
    }

    fn redact_sample(&mut self, grammar: &GrammarProfile) {
        match self {
            Self::LoggedFailure(row) => row.redact(),
            // Whole reads belong to a scan. The archive takes their rows one by one.
            _ => {
                if let Some(row) = self.read_row_mut() {
                    row.mask_texts(grammar);
                }
            }
        }
    }

    fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        match self {
            Self::LoggedFailure(row) => fields.add(DefinitionContentKind::Sql, "statement", &row.statement),
            _ => {
                if let Some(row) = self.read_row() {
                    row.record_texts(fields);
                }
            }
        }
    }

    fn replaced_parts(&self) -> Result<Vec<ReplacedPart>> {
        Ok(vec![])
    }

    fn withdraw_for_sharing(&mut self, hidden: &mut HiddenValues) -> FactShareDisposition {
        match self {
            Self::LoggedFailure(_) | Self::SourceQuestion(_) => FactShareDisposition::OutsideSnapshot,
            _ => self.read_row_mut().map_or(FactShareDisposition::Keep, |row| row.share(hidden)),
        }
    }

    fn redact_for_sharing(
        &mut self,
        grammar: &GrammarProfile,
        _: &DatabaseIdentity,
        _: &mut ObservedSourceId,
        _: &mut Host,
    ) -> FactShareDisposition {
        self.redact_presentation(grammar);
        FactShareDisposition::Keep
    }

    fn redact_maintenance_statement(&mut self, redact: &dyn Fn(&mut NativeIdentity)) {
        if let Self::MaintenanceProgress(point) = self
            && let Some(statement) = &mut point.statement
        {
            redact(statement);
        }
    }
}

#[cfg(test)]
mod tests;
