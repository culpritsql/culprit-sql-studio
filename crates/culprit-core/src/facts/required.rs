//! What every engine must say about its facts before Culprit reads, stores, publishes or shares one.

use crate::redact::SourceLabels;
use crate::telemetry::publication::PreparedNative;
use culprit_model::{DatabaseIdentity, GrammarProfile, MeasurementScope, NativeIdentity, Result, redact::HiddenValues};
use culprit_protocol::{DefinitionFields, ObservedSourceId, redact::FactShareDisposition};

/// No answer here has a default. An engine with nothing to hide says so itself, and a new engine doesn't compile until
/// it has answered.
pub(super) trait RequiredAnswers {
    /// The one place this fact has in a snapshot, and the read it must come from. `None` is a fact with no place there,
    /// and nothing checks which read it came from. A kind of fact that fills several places names the one it is for.
    fn snapshot_slot(&self) -> Option<(Option<&'static str>, (&str, MeasurementScope))>;
    /// Redact a collected row before it is stored.
    fn redact_sample(&mut self, grammar: &GrammarProfile);
    /// Name each definition in a row, such as its SQL and plans. Those that aren't named are never checked.
    fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>);
    /// Leave out of a publication what its readers may not see.
    fn prepare_publication(&self, row: &mut PreparedNative) -> Result<()>;
    /// Take out of a shared report the facts it can't hold, before the rest is redacted.
    fn withdraw_for_sharing(&mut self, hidden: &mut HiddenValues) -> FactShareDisposition;
    fn redact_for_sharing(
        &mut self,
        grammar: &GrammarProfile,
        database: &DatabaseIdentity,
        source: &mut ObservedSourceId,
        labels: &mut SourceLabels,
    ) -> FactShareDisposition;
    /// Hide what is private in the statement that a running maintenance command belongs to.
    fn redact_maintenance_statement(&mut self, redact: &dyn Fn(&mut NativeIdentity));
}
