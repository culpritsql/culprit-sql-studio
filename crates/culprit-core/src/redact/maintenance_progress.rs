//! Progress snapshots may occur more than once in saved input. Validate the
//! original membership before editing it, then check the projected binding.
use super::visit::{visit_activity_context, visit_observation};
use super::{SourceLabels, redact_activity_context_for_sharing};
use crate::{facts::EngineFact, telemetry::MaintenanceProgressSnapshot};
use culprit_model::redact::{redact_native_identity, visit_native_identity};
use culprit_model::{Result, SensitiveKind, StampLookup, dialect::grammar::GrammarProfile};
use culprit_protocol::{
    CollectionStop,
    redact::{redact_partition, redact_read_context, redact_target, visit_partition, visit_read_context, visit_target},
};

pub(super) fn visit(evidence: &MaintenanceProgressSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::SourceName, &evidence.source);
    visit_read_context(&evidence.context, visit);
    if let Some(focus) = &evidence.result.focus {
        visit_activity_context(&focus.original, visit);
        visit_target(&focus.target, visit);
        visit_partition(&focus.partition, visit);
        visit(SensitiveKind::Epoch, &focus.epoch);
        visit_native_identity(&focus.statement_identity, visit);
    }
    for row in &evidence.observations {
        visit_observation(row, visit);
        if let Some(statement) = row.body.engine_fact().and_then(EngineFact::maintenance_statement) {
            visit_native_identity(statement, visit);
        }
    }
}

pub(super) fn redact(
    evidence: &mut MaintenanceProgressSnapshot,
    source: &str,
    grammar: &GrammarProfile,
    lookup: &StampLookup<'_>,
    labels: &mut SourceLabels<'_, '_>,
) -> Result<()> {
    if source != evidence.source || !evidence.is_valid() {
        return Err(CollectionStop::InvalidPage.error());
    }
    labels.try_read(|labels| {
        evidence.source = labels.name(source);
        evidence.coverage.source.clone_from(&evidence.source);
        redact_read_context(&mut evidence.context, lookup);
        if let Some(focus) = &mut evidence.result.focus {
            redact_target(&mut focus.target, lookup);
            redact_partition(&mut focus.partition, lookup);
            focus.epoch = lookup.mask(SensitiveKind::Epoch, &focus.epoch);
            focus.original.redact_for_grammar(grammar);
            redact_activity_context_for_sharing(&mut focus.original, lookup);
            redact_native_identity(&mut focus.statement_identity, lookup);
            focus.original.statement_identity = Some(focus.statement_identity.clone());
        }
        for row in &mut evidence.observations {
            labels.observation(row);
            if let Some(fact) = row.body.engine_fact_mut() {
                fact.redact_maintenance_statement(&|id| redact_native_identity(id, lookup));
            }
        }
        if !evidence.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(())
    })
}
