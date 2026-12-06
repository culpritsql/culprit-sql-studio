//! Tracked session allocation evidence belongs to its shared instance, never a current event's database label.
use super::super::{
    CapturedState, EvidenceCapture, ObservationBody, Result, Roster, SharedResourceKind, SnapshotDataset,
    admit_selected, invalid,
};
use crate::collected_resource_analysis::CollectedMemoryParticipantsAnalysis;
use crate::telemetry::MysqlDataset;
use culprit_model::locate_error;

pub fn session_memory(capture: &EvidenceCapture) -> Result<CollectedMemoryParticipantsAnalysis> {
    session_memory_impl(capture, None)
}

pub fn session_memory_in(
    capture: &EvidenceCapture,
    roster: &crate::Roster,
) -> Result<CollectedMemoryParticipantsAnalysis> {
    session_memory_impl(capture, Some(roster))
}

fn session_memory_impl(
    capture: &EvidenceCapture,
    roster: Option<&crate::Roster>,
) -> Result<CollectedMemoryParticipantsAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mysql(MysqlDataset::SessionMemory))?;
    input.shared(&[SharedResourceKind::Instance])?;
    let bounds = input.bounds()?;
    let observations = input
        .rows()?
        .into_iter()
        .map(|row| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                crate::facts::MysqlFact::SessionMemory(observation),
            )) = &row.body
            else {
                return Err(locate_error!(invalid()));
            };
            if !bounds.contains(&observation.observed_at)
                || observation.current_context.as_ref().is_some_and(|context| !bounds.contains(&context.observed_at))
            {
                return Err(locate_error!(invalid()));
            }
            Ok(observation.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let source = input.outcome(observations.len())?;
    if let Some(roster) = roster {
        admit_selected(capture, roster)?;
    }
    let report = culprit_core::analysis::session_memory::explain(&observations, Some(&source))?;
    Ok(CollectedMemoryParticipantsAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report,
    })
}
