//! What Culprit asks about every fact before it's read, stored, published or shared.
use crate::evidence::YugabyteFact;
use culprit_model::{DatabaseIdentity, GrammarProfile, MeasurementScope, NativeIdentity, Result, redact::HiddenValues};
use culprit_protocol::maintenance_progress::MaintenanceProgressSnapshot;
use culprit_protocol::{
    DefinitionFields, ObservedSourceId,
    redact::{FactShareDisposition, ShareRows},
    required_answers::{ReplacedPart, RequiredAnswers},
};

impl<Host: ShareRows, Focus, Row> RequiredAnswers<Host> for YugabyteFact<MaintenanceProgressSnapshot<Focus, Row>> {
    fn snapshot_slot(&self) -> Option<(Option<&'static str>, (&str, MeasurementScope))> {
        Some((None, self.singleton_envelope(|read| &read.source)?))
    }

    fn redact_sample(&mut self, grammar: &GrammarProfile) {
        match self {
            // Names, IDs, states, clocks and counts.
            Self::Termination(_) | Self::MaintenanceProgress(_) | Self::SourceQuestion(_) => {}
            Self::NodeWork(work) => work.redact(grammar),
            // Whole reads belong to a scan. The archive takes their rows one by one.
            Self::ActivityHistory(_)
            | Self::TerminationHistory(_)
            | Self::NodeResources(_)
            | Self::MaintenanceProgressRead(_) => {}
        }
    }

    fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        if let Self::NodeWork(work) = self {
            work.record_definitions(fields);
        }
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
