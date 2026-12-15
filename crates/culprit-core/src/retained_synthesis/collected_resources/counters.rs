//! Reopen the same admitted populations used by local counter reports.
use super::{EvidenceCapture, Result, Roster, SnapshotDataset};
use crate::{StatementWorkReport, analysis, collected_resource_analysis::CollectedResourceAnalysis};
use culprit_evidence::original_projection::state::reports::{SnapshotSources, invalid_receipt};
use culprit_model::engine_access::EngineAccess;
use culprit_protocol::reports::connection_outcome_report::ConnectionOutcomeReport;

pub fn connection_outcomes_in(
    capture: &EvidenceCapture,
    roster: &Roster,
) -> Result<CollectedResourceAnalysis<Box<ConnectionOutcomeReport>>> {
    roster.require(&capture.source().target.engine())?;
    super::admit_selected(capture, roster)?;
    connection_outcomes(capture)
}

pub fn connection_outcomes(
    capture: &EvidenceCapture,
) -> Result<CollectedResourceAnalysis<Box<ConnectionOutcomeReport>>> {
    capture.snapshot_report::<crate::Observation, _>(&[SnapshotDataset::Operational], SnapshotSources::All, |input| {
        if input.observations.iter().any(|row| !matches!(row.body, crate::ObservationBody::CounterSet(_))) {
            return Err(culprit_model::error_detail::DeliveryProblem::UnsupportedSchema.error());
        }
        analysis::connection_outcomes::explain_recorded(input).map(Box::new).map_err(invalid_receipt)
    })
}

pub fn statement_work_in(
    capture: &EvidenceCapture,
    roster: &Roster,
) -> Result<CollectedResourceAnalysis<StatementWorkReport>> {
    capture.snapshot_report::<crate::Observation, _>(
        &[SnapshotDataset::StatementCounters],
        SnapshotSources::SoleDatabase,
        |input| {
            let engine = EngineAccess::admitted(roster.require(&input.source.target.engine())?);
            analysis::statement_work::explain_recorded(input, engine).map_err(invalid_receipt)
        },
    )
}
