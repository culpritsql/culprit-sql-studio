//! Explain the exact original cached-entry rows; no workload, current request or live lookup is synthesized.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset, StatementGrantSnapshot, invalid};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::NativeDataset;
use culprit_model::locate_error;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::statements::StatementGrantReport;

pub fn statement_grants_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<StatementGrantReport>> {
    roster.require(&capture.source().target.engine())?;
    super::super::admit_selected(capture, roster)?;
    statement_grants(capture)
}

pub fn statement_grants(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<StatementGrantReport>> {
    let input =
        CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::StatementGrants)))?;
    input.database()?;
    input.bounds()?;
    let observations = input
        .rows()
        .iter()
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
    let source = input.outcome()?;
    let snapshot = StatementGrantSnapshot {
        capture: capture.capture().clone(),
        description: capture.source().clone(),
        observations,
    };
    let report =
        culprit_core::analysis::statement_grants::explain_read(&[snapshot], &[source], capture.is_read_complete())
            .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(capture.with_report(report))
}
