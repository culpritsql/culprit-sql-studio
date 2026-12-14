//! Tracked session allocation evidence belongs to its shared instance, never a current event's database label.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset, admit_selected, invalid};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::telemetry::NativeDataset;
use culprit_model::identity::SharedResourceKind;
use culprit_model::locate_error;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;

pub fn session_memory(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<MemoryParticipantsReport>> {
    session_memory_impl(capture, None)
}

pub fn session_memory_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<MemoryParticipantsReport>> {
    session_memory_impl(capture, Some(roster))
}

fn session_memory_impl(
    capture: &EvidenceCapture,
    roster: Option<&culprit_model::Roster>,
) -> Result<CollectedResourceAnalysis<MemoryParticipantsReport>> {
    let input =
        CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::SessionMemory)))?;
    let instance = input.shared(&[SharedResourceKind::Instance])?;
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
            culprit_mysql_knowledge::synthesis::verify_session_memory(instance, &bounds, observation)?;
            Ok(observation.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let source = input.outcome()?;
    if let Some(roster) = roster {
        admit_selected(capture, roster)?;
    }
    let report = culprit_mysql_knowledge::session_memory::explain(&observations, Some(&source))?;
    Ok(capture.with_report(report))
}
