//! What every engine must say about its facts before Culprit reads, stores, publishes or shares one.

use super::NativeSlot;
use crate::redact::SourceLabels;
use crate::telemetry::publication::PreparedNative;
use culprit_model::{DatabaseIdentity, GrammarProfile, MeasurementScope, Result, SensitiveKind, StampLookup};
use culprit_protocol::{DefinitionFields, ObservedSourceId, redact::FactShareDisposition};

/// No answer here has a default. An engine with nothing to hide says so itself, and a new engine doesn't compile until
/// it has answered.
pub(super) trait RequiredAnswers {
    /// The one place this fact has in a snapshot, and the read it must come from. `None` is a fact with no place there,
    /// and nothing checks which read it came from.
    fn snapshot_slot(&self) -> Option<(NativeSlot, (&str, MeasurementScope))>;
    /// Redact a collected row before it is stored.
    fn redact_sample(&mut self, grammar: &GrammarProfile);
    /// Name each definition in a row, such as its SQL and plans. Those that aren't named are never checked.
    fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>);
    /// Leave out of a publication what its readers may not see.
    fn prepare_publication(&self, row: &mut PreparedNative) -> Result<()>;
    /// Take out of a shared report the facts it can't hold, before the rest is redacted.
    fn withdraw_for_sharing(&mut self, lookup: &StampLookup<'_>) -> FactShareDisposition;
    fn redact_for_sharing(
        &mut self,
        grammar: &GrammarProfile,
        database: &DatabaseIdentity,
        source: &mut ObservedSourceId,
        labels: &mut SourceLabels<'_, '_>,
        lookup: &StampLookup<'_>,
    ) -> FactShareDisposition;
    /// Show each private name in the fact, so that a shared report can be searched for it.
    fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str));
}
