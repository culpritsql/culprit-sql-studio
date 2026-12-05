//! Explain the exact original cached-entry rows; no workload, current request or live lookup is synthesized.
use super::super::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedStatementGrantAnalysis;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::telemetry::MssqlDataset;
use culprit_model::locate_error;

pub fn statement_grants(capture: &EvidenceCapture) -> Result<CollectedStatementGrantAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::StatementGrants))?;
    input.database()?;
    input.bounds()?;
    let observations = input
        .rows()?
        .into_iter()
        .map(|observation| {
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlStatementGrants(grant),
            )) = &observation.body
            else {
                return Err(locate_error!(invalid()));
            };
            Ok(grant.as_ref().clone())
        })
        .collect::<Result<Vec<_>>>()?;
    let source = input.outcome(observations.len())?;
    let snapshot = StatementGrantSnapshot {
        capture: capture.capture().clone(),
        description: capture.source().clone(),
        observations,
    };
    let report = culprit_checks::statement_grants::explain_read(&[snapshot], &[source], capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedStatementGrantAnalysis { context: crate::collected_context::from_capture(capture), report })
}
