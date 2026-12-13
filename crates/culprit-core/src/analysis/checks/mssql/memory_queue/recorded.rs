//! Admit a native memory queue acquisition before supplying it to the owner.

use culprit_mssql::request_work::memory::ExecutionGrantState;

use culprit_model::plan::digest;

use crate::SnapshotDraft as Snapshot;
use crate::analysis::support::request_memory::qualified_participants_in;
use culprit_model::coverage::SourceState;
use culprit_model::engine_access::EngineAccess;
use culprit_model::reports::memory_participants::MemoryParticipantMechanism;
use culprit_mssql::memory_queue::{QueueParticipant, QueuePoint};

pub(super) fn qualified(snapshot: &Snapshot, access: EngineAccess) -> Option<QueuePoint> {
    let captured = snapshot.pressure.as_ref()?.native.request_memory.as_ref()?;
    let database = captured.context.target.database()?;
    if !captured.is_valid()
        || !captured.context.has_qualified_local_owner()
        || !snapshot.compare_target_namespace(&captured.context.target).allows_comparison()
    {
        return None;
    }
    let mut sources = snapshot.sources.iter().filter(|source| *source.source == *captured.source);
    let source = sources.next()?;
    if sources.next().is_some() || !matches!(source.state, SourceState::Collected | SourceState::Partial) {
        return None;
    }
    let observations: Vec<_> = captured.observations.iter().collect();
    let mut participants = qualified_participants_in(&captured.context, &observations, Some(source), access).ok()?;
    participants.sort_by(|left, right| left.key().cmp(right.key()));
    let participants = participants.iter().filter(|participant| participant.request().is_some()).collect::<Vec<_>>();
    let rows = participants
        .iter()
        .map(|participant| {
            let observation = participant.observation();
            let request = participant.qualified_request().expect("only qualified participants enter a native point");
            QueueParticipant {
                key: participant.key().to_owned(),
                request: request.clone(),
                statement: participant.current_statement().cloned(),
                resource: participant.resource().cloned(),
                waiting: observation.state == ExecutionGrantState::Waiting,
                granted: observation.state == ExecutionGrantState::Granted,
                requested_kibibytes: observation.requested_kibibytes.clone(),
                granted_kibibytes: observation.granted_kibibytes.clone(),
                output_reservation: participant.mechanism()
                    == Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait),
            }
        })
        .collect();
    let identity = serde_json::to_vec(&(&captured.context, &captured.source, &captured.observed_at)).ok()?;
    Some(QueuePoint {
        key: format!("recorded:{}", digest(&identity)),
        source_state: source.state,
        observed_at: captured.observed_at.clone(),
        database: database.database.clone(),
        participants: rows,
    })
}

#[cfg(test)]
mod tests;
