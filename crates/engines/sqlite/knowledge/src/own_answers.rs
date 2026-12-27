//! What Culprit asks about every fact before it's read, stored, published or shared.
use crate::evidence::SqliteFact;
use culprit_model::{
    DatabaseIdentity, GrammarProfile, MeasurementScope, NativeIdentity, Result,
    redact::{HiddenValues, redact_reference},
};
use culprit_protocol::{
    DefinitionFields, ObservedSourceId,
    redact::{FactShareDisposition, ShareRows},
    required_answers::{ReplacedPart, RequiredAnswers},
};

impl<Host: ShareRows> RequiredAnswers<Host> for SqliteFact {
    fn snapshot_slot(&self) -> Option<(Option<&'static str>, (&str, MeasurementScope))> {
        Some((None, self.singleton_envelope()))
    }

    fn redact_sample(&mut self, _: &GrammarProfile) {
        self.withhold_row_ids();
    }

    fn record_definitions<'a>(&'a self, _: &mut DefinitionFields<'a, '_>) {}

    fn replaced_parts(&self) -> Result<Vec<ReplacedPart>> {
        Ok(vec![])
    }

    fn withdraw_for_sharing(&mut self, _: &mut HiddenValues) -> FactShareDisposition {
        FactShareDisposition::Keep
    }

    fn redact_for_sharing(
        &mut self,
        _: &GrammarProfile,
        _: &DatabaseIdentity,
        _: &mut ObservedSourceId,
        _: &mut Host,
    ) -> FactShareDisposition {
        self.withhold_row_ids();
        if let Self::FileHealth(health) = self
            && let Some(reference) = health.before.as_mut().and_then(|reading| reading.reference.as_mut())
        {
            redact_reference(reference);
        }
        FactShareDisposition::Keep
    }

    fn redact_maintenance_statement(&mut self, _: &dyn Fn(&mut NativeIdentity)) {}
}

#[cfg(test)]
mod tests;
