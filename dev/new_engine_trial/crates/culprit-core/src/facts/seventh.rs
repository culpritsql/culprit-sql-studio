//! The new engine trial's facts.

use super::{EngineFact, NativeSlot, required::RequiredAnswers};
use crate::redact::SourceLabels;
use crate::telemetry::publication::PreparedNative;
use culprit_model::{DatabaseIdentity, GrammarProfile, MeasurementScope, Result, SensitiveKind, StampLookup};
use culprit_protocol::{DefinitionFields, ObservedSourceId, redact::FactShareDisposition};
use culprit_seventh_knowledge::SeventhFact;
use std::mem::discriminant;

impl From<SeventhFact> for EngineFact {
    fn from(fact: SeventhFact) -> Self {
        Self::Seventh(fact)
    }
}

impl RequiredAnswers for SeventhFact {
    fn snapshot_slot(&self) -> Option<(NativeSlot, (&str, MeasurementScope))> {
        Some((NativeSlot::Seventh(discriminant(self)), self.singleton_envelope()))
    }

    fn redact_sample(&mut self, _: &GrammarProfile) {}

    fn record_definitions<'a>(&'a self, _: &mut DefinitionFields<'a, '_>) {}

    fn prepare_publication(&self, _: &mut PreparedNative) -> Result<()> {
        Ok(())
    }

    fn withdraw_for_sharing(&mut self, _: &StampLookup<'_>) -> FactShareDisposition {
        FactShareDisposition::Keep
    }

    fn redact_for_sharing(
        &mut self,
        _: &GrammarProfile,
        _: &DatabaseIdentity,
        _: &mut ObservedSourceId,
        _: &mut SourceLabels<'_, '_>,
        _: &StampLookup<'_>,
    ) -> FactShareDisposition {
        let Self::CacheFile { path } = self;
        path.clear();
        FactShareDisposition::Keep
    }

    fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str)) {
        let Self::CacheFile { path } = self;
        visit(SensitiveKind::FilePath, path);
    }
}
