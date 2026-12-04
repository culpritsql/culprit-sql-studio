//! Authenticated task counters reuse the same explanation as an explicit scan, without a synthetic workload.
use super::super::*;
use culprit_core::collected_resource_analysis::CollectedTaskSpaceAnalysis;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::telemetry::MssqlDataset;
use culprit_model::locate_error;

pub fn task_space_in(capture: &EvidenceCapture, roster: &culprit_core::Roster) -> Result<CollectedTaskSpaceAnalysis> {
    task_space_impl(capture, roster)
}

fn task_space_impl(capture: &EvidenceCapture, roster: &culprit_core::Roster) -> Result<CollectedTaskSpaceAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::TaskSpace))?;
    let database = input.database()?;
    let bounds = input.bounds()?;
    let observations = input
        .rows()?
        .into_iter()
        .map(|row| {
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::TaskSpace(observation),
            )) = &row.body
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
    let engine = culprit_core::EngineAccess::admitted(roster.require(&capture.source().target.engine())?);
    let report = culprit_checks::task_space::explain(&observations, Some(&source), engine)?;
    Ok(CollectedTaskSpaceAnalysis { context: crate::collected_context::from_capture(capture), report })
}
