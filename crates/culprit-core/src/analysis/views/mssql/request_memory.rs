//! Bind execution-reservation observations to the owner's pure request-memory interpreter.
use crate::{maintenance::classify_maintenance_for_grammar, telemetry::ExecutionGrantObservation};
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_model::{MaintenanceKind, Result, coverage::SourceOutcome};
use culprit_mssql::request_work::memory::{participants::qualified_participants, report::render_participants};
use culprit_protocol::{NativeReadContext, maintenance::MaintenanceClassification};

pub struct RequestMemoryEvidence<'a> {
    pub context: &'a NativeReadContext,
    pub observations: &'a [&'a ExecutionGrantObservation],
}

/// Scan and archived evidence use the same bounded native observations. Unknown request ownership remains unknown;
/// reserved, used and peak memory are never interchangeable or summed into an inferred database demand.
pub fn explain_in(
    evidence: RequestMemoryEvidence<'_>,
    source: Option<&SourceOutcome>,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<MemoryParticipantsReport> {
    engine.require_owner(evidence.context.target.engine())?;
    let cases = qualified_participants(evidence.context, evidence.observations, source, |request| {
        request.wait.as_ref()?.native_type.as_deref()
    })?;
    let grammar = engine.grammar();
    Ok(render_participants(evidence.context, evidence.observations, cases, source, |request| {
        classify_maintenance_for_grammar(grammar, request)
            == MaintenanceClassification::Maintenance { kind: MaintenanceKind::IndexRebuild }
    }))
}

#[cfg(test)]
pub(crate) mod tests;
