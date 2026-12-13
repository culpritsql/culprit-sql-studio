//! Match each original activity observation to its owner before projecting maintenance inputs.
use crate::{
    maintenance::classify_maintenance_for_grammar,
    telemetry::{ActivityFrameEvidence, ActivityFrameRow, CollectionDescription},
};
use culprit_checks::views::maintenance::{self, MaintenanceRequest};
use culprit_model::{ResolvedEngine, Result, engine_access::EngineAccess};
use culprit_protocol::maintenance::MaintenanceReport;

pub fn explain_in(
    source: &CollectionDescription,
    rows: &[ActivityFrameRow<'_>],
    read_complete: bool,
    owner: ResolvedEngine,
) -> Result<MaintenanceReport> {
    let frame = ActivityFrameEvidence::new(source, rows, read_complete)?;
    EngineAccess::admitted(owner).require_owner(source.target.engine())?;
    let grammar = owner.grammar();
    let requests = rows.iter().map(|row| {
        let observation = row.observation;
        MaintenanceRequest {
            row: observation,
            classification: classify_maintenance_for_grammar(grammar, observation),
            blocking_status: observation.blocking_status,
            waiting_on_lock: observation.waiting_on_lock,
            elapsed_ms: observation.elapsed_ms.as_deref(),
            counters: observation.request_counters.as_ref(),
        }
    });
    Ok(maintenance::explain(super::activity_read(&frame), requests))
}

#[cfg(test)]
pub(super) mod tests;
