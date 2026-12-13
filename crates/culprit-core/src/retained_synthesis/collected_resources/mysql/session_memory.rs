//! Tracked session allocation evidence belongs to its shared instance, never a current event's database label.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset, admit_selected, invalid};
use crate::collected_resource_analysis::CollectedMemoryParticipantsAnalysis;
use crate::telemetry::NativeDataset;
use culprit_model::identity::SharedResourceKind;
use culprit_model::locate_error;
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;

pub fn session_memory(capture: &EvidenceCapture) -> Result<CollectedMemoryParticipantsAnalysis> {
    session_memory_impl(capture, None)
}

pub fn session_memory_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedMemoryParticipantsAnalysis> {
    session_memory_impl(capture, Some(roster))
}

fn session_memory_impl(
    capture: &EvidenceCapture,
    roster: Option<&culprit_model::Roster>,
) -> Result<CollectedMemoryParticipantsAnalysis> {
    let input =
        CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::SessionMemory)))?;
    input.shared(&[SharedResourceKind::Instance])?;
    let bounds = input.bounds()?;
    let observations = input
        .rows()
        .iter()
        .map(|row| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                crate::facts::MysqlFact::SessionMemory(observation),
            )) = &row.body
            else {
                return Err(locate_error!(invalid()));
            };
            culprit_mysql_knowledge::synthesis::verify_session_memory_bounds(&bounds, observation)?;
            Ok(observation.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let source = input.outcome()?;
    if let Some(roster) = roster {
        admit_selected(capture, roster)?;
    }
    let report = culprit_mysql_knowledge::session_memory::explain(&observations, Some(&source))?;
    Ok(CollectedMemoryParticipantsAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
