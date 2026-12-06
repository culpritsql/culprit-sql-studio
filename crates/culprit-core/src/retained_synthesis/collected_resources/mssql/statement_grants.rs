//! Explain the exact original cached-entry rows; no workload, current request or live lookup is synthesized.
use super::super::{
    CapturedState, EvidenceCapture, ObservationBody, Result, SnapshotDataset, StatementGrantSnapshot, invalid,
};
use crate::collected_resource_analysis::CollectedStatementGrantAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::MssqlDataset;
use culprit_model::locate_error;

pub fn statement_grants(capture: &EvidenceCapture) -> Result<CollectedStatementGrantAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::StatementGrants))?;
    input.database()?;
    input.bounds()?;
    let observations = input
        .rows()?
        .into_iter()
        .map(|observation| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlStatementGrants(grant),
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
    let report =
        culprit_core::analysis::statement_grants::explain_read(&[snapshot], &[source], capture.is_read_complete())
            .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedStatementGrantAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report,
    })
}
