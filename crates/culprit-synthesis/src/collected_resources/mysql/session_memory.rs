//! Tracked session allocation evidence belongs to its shared instance, never a current event's database label.
use super::super::*;
use culprit_core::collected_resource_analysis::CollectedMemoryParticipantsAnalysis;
use culprit_core::locate_error;
use culprit_core::telemetry::MysqlDataset;

pub fn session_memory(capture: &EvidenceCapture) -> Result<CollectedMemoryParticipantsAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mysql(MysqlDataset::SessionMemory))?;
    input.shared(&[SharedResourceKind::Instance])?;
    let bounds = input.bounds()?;
    let observations = input
        .rows()?
        .into_iter()
        .map(|row| {
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
                culprit_core::facts::MysqlFact::SessionMemory(observation),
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
    let report = culprit_checks::session_memory::explain(&observations, Some(&source))?;
    Ok(CollectedMemoryParticipantsAnalysis { context: crate::collected_context::from_capture(capture), report })
}
