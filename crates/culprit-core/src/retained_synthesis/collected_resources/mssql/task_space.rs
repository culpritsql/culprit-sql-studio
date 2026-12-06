//! Authenticated task counters reuse the same explanation as an explicit scan, without a synthetic workload.
use super::super::{
    CapturedState, EvidenceCapture, ObservationBody, Result, Roster, SnapshotDataset, admit_selected, invalid,
};
use crate::collected_resource_analysis::CollectedTaskSpaceAnalysis;
use crate::telemetry::MssqlDataset;
use culprit_model::locate_error;

pub fn task_space_in(capture: &EvidenceCapture, roster: &crate::Roster) -> Result<CollectedTaskSpaceAnalysis> {
    task_space_impl(capture, roster)
}

fn task_space_impl(capture: &EvidenceCapture, roster: &crate::Roster) -> Result<CollectedTaskSpaceAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::TaskSpace))?;
    let database = input.database()?;
    let bounds = input.bounds()?;
    let observations = input
        .rows()?
        .into_iter()
        .map(|row| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TaskSpace(
                observation,
            ))) = &row.body
            else {
                return Err(locate_error!(invalid()));
            };
            if !bounds.contains(&observation.observed_at)
                || [&observation.before_check, &observation.after_check]
                    .into_iter()
                    .flatten()
                    .any(|check| !bounds.contains(&check.observed_at))
                || !observation.fits_database_capture(&database.database)
            {
                return Err(locate_error!(invalid()));
            }
            Ok(observation.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let source = input.outcome(observations.len())?;
    {
        admit_selected(capture, roster)?;
    }
    let engine = crate::EngineAccess::admitted(roster.require(&capture.source().target.engine())?);
    let report = culprit_core::analysis::task_space::explain(&observations, Some(&source), engine)?;
    Ok(CollectedTaskSpaceAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report,
    })
}
