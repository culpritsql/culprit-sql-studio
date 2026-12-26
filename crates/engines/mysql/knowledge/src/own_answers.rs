//! What Culprit asks about every fact before it's read, stored, published or shared.
use crate::{facts::MysqlFact, jobs::ScheduledEventRecord};
use culprit_model::{
    DatabaseIdentity, GrammarProfile, MeasurementScope, NativeIdentity, Result, message, redact::HiddenValues,
};
use culprit_protocol::{
    DefinitionFields, ObservedSourceId,
    capture_history::SavedCapture,
    redact::{FactShareDisposition, ShareRows},
    required_answers::{ReplacedPart, RequiredAnswers},
};

impl<Host, Row, Read, Focus> RequiredAnswers<Host> for MysqlFact<Row, Read, Focus>
where
    Host: ShareRows,
    Row: ScheduledEventRecord,
    Read: SavedCapture,
{
    fn snapshot_slot(&self) -> Option<(Option<&'static str>, (&str, MeasurementScope))> {
        Some((None, self.singleton_envelope()?))
    }

    fn redact_sample(&mut self, _: &GrammarProfile) {
        self.redact_sample();
    }

    fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        self.record_definitions(fields);
    }

    fn replaced_parts(&self) -> Result<Vec<ReplacedPart>> {
        Ok(vec![])
    }

    fn withdraw_for_sharing(&mut self, _: &mut HiddenValues) -> FactShareDisposition {
        self.snapshot_disposition()
    }

    fn redact_for_sharing(
        &mut self,
        grammar: &GrammarProfile,
        _: &DatabaseIdentity,
        _: &mut ObservedSourceId,
        _: &mut Host,
    ) -> FactShareDisposition {
        match self {
            Self::GroupReplication(read) => {
                read.prepare_for_sharing(message!("view.group_replication.invalid"), grammar);
            }
            Self::Galera(read) => read.prepare_for_sharing(message!("view.galera.invalid"), grammar),
            _ => return self.redact_for_sharing(),
        }
        FactShareDisposition::Keep
    }

    fn redact_maintenance_statement(&mut self, _: &dyn Fn(&mut NativeIdentity)) {}
}
