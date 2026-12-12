//! Authenticated task counters reuse the same explanation as an explicit scan, without a synthetic workload.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset, admit_selected};
use crate::collected_resource_analysis::CollectedTaskSpaceAnalysis;
use crate::retained_synthesis::operational_reports::task_allocations;
use crate::telemetry::MssqlDataset;

pub fn task_space_in(capture: &EvidenceCapture, roster: &crate::Roster) -> Result<CollectedTaskSpaceAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::TaskSpace))?;
    let database = input.database()?;
    let bounds = input.bounds()?;
    let observations = task_allocations(input.rows()?, &database.database, &bounds)?;
    let source = input.outcome(observations.len())?;
    admit_selected(capture, roster)?;
    let engine = crate::EngineAccess::admitted(roster.require(&capture.source().target.engine())?);
    let report = culprit_core::analysis::task_space::explain(&observations, Some(&source), engine)?;
    Ok(CollectedTaskSpaceAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report,
    })
}
