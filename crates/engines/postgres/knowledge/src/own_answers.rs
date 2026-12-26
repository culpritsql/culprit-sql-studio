//! What Culprit asks about every fact before it's read, stored, published or shared.
use crate::{
    facts::PostgresFact,
    redact::SharedSchedulerRow,
    secondary_recovery::{RecoveryConflicts, RecoveryReplay},
};
use culprit_model::{DatabaseIdentity, GrammarProfile, MeasurementScope, NativeIdentity, Result, redact::HiddenValues};
use culprit_protocol::{
    DefinitionFields, ObservedSourceId,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    redact::{FactShareDisposition, ShareRows},
    required_answers::{ReplacedPart, RequiredAnswers},
};
use serde::Serialize;

impl<Host, N, L, Row, Focused, Conflicts, Replay> RequiredAnswers<Host>
    for PostgresFact<Row, Focused, RequestPoint<N, L>, ActivityRequestFocus<RequestPoint<N, L>>, Conflicts, Replay>
where
    Host: ShareRows,
    N: RequestSession + Serialize,
    L: ActivityLock + Serialize,
    Row: SharedSchedulerRow,
    Conflicts: RecoveryConflicts,
    Replay: RecoveryReplay,
{
    fn snapshot_slot(&self) -> Option<(Option<&'static str>, (&str, MeasurementScope))> {
        Some((None, self.singleton_envelope()?))
    }

    fn redact_sample(&mut self, grammar: &GrammarProfile) {
        self.redact_sample(
            |actor| actor.redact_for_grammar(grammar),
            |request| request.original.redact_for_grammar(grammar),
        );
    }

    fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        self.record_definitions(fields);
    }

    fn replaced_parts(&self) -> Result<Vec<ReplacedPart>> {
        match self {
            Self::ReadableSecondaryRecovery(point) => point.replaced_parts(),
            _ => Ok(vec![]),
        }
    }

    fn withdraw_for_sharing(&mut self, _: &mut HiddenValues) -> FactShareDisposition {
        self.snapshot_disposition()
    }

    fn redact_for_sharing(
        &mut self,
        _: &GrammarProfile,
        database: &DatabaseIdentity,
        source: &mut ObservedSourceId,
        _: &mut Host,
    ) -> FactShareDisposition {
        self.redact_for_sharing(&database.database, source)
    }

    fn redact_maintenance_statement(&mut self, redact: &dyn Fn(&mut NativeIdentity)) {
        self.redact_maintenance_statement(redact);
    }
}
