//! What Culprit asks about every fact before it's read, stored, published or shared.
use crate::{
    backend_activity::HostSession,
    facts::FactOf,
    redact::SharedSchedulerRow,
    secondary_recovery::{RecoveryConflicts, RecoveryReplay},
};
use culprit_model::{DatabaseIdentity, GrammarProfile, MeasurementScope, NativeIdentity, Result, redact::HiddenValues};
use culprit_protocol::{
    DefinitionFields, ObservedSourceId,
    activity::ActivityLock,
    declared_reads::RowsOfReads,
    redact::{FactShareDisposition, ShareRows},
    required_answers::{ReplacedPart, RequiredAnswers},
};
use serde::Serialize;

impl<Host, N, L, Row, Focused, Conflicts, Replay> RequiredAnswers<Host>
    for FactOf<Row, Focused, N, L, Conflicts, Replay>
where
    Host: ShareRows,
    N: HostSession + Serialize,
    L: ActivityLock + Serialize,
    Row: SharedSchedulerRow,
    Conflicts: RecoveryConflicts + 'static,
    Replay: RecoveryReplay + 'static,
{
    fn snapshot_slot(&self) -> Option<(Option<&'static str>, (&str, MeasurementScope))> {
        Some((None, self.singleton_envelope()?))
    }

    fn redact_sample(&mut self, grammar: &GrammarProfile) {
        self.redact_sample(grammar);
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

    fn withdraw_for_sharing(&mut self, hidden: &mut HiddenValues) -> FactShareDisposition {
        match self.read_row_mut() {
            Some(row) => row.share(hidden),
            None => self.snapshot_disposition(),
        }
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
