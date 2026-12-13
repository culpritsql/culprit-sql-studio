//! Authenticated task counters reuse the same explanation as an explicit scan, without a synthetic workload.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset, admit_selected};
use crate::collected_resource_analysis::CollectedTaskSpaceAnalysis;
use crate::retained_synthesis::operational_reports::task_allocations;
use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn task_space_in(capture: &EvidenceCapture, roster: &culprit_model::Roster) -> Result<CollectedTaskSpaceAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)))?;
    let database = input.database()?;
    let bounds = input.bounds()?;
    let source = input.outcome()?;
    let observations = task_allocations(input.into_rows(), &database.database, &bounds)?;
    admit_selected(capture, roster)?;
    let engine =
        culprit_model::engine_access::EngineAccess::admitted(roster.require(&capture.source().target.engine())?);
    let report =
        culprit_mssql::request_work::task_space::report::explain(&observations, Some(&source), engine.grammar())?;
    Ok(CollectedTaskSpaceAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
