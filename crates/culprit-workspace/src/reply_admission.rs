//! Validate typed replies before surface-specific projection.
use culprit_core::{QueryProgress, WarehouseWindowReport};
use culprit_model::{
    EngineId, OwnerVisitor, Roster,
    error::{Error, Result},
    error_detail::DeliveryProblem,
};
use culprit_protocol::IncidentDatabaseSelector;

pub fn admit_progress_reply(roster: &Roster, expected: EngineId, progress: &QueryProgress) -> Result<()> {
    if let Some(plan) = &progress.plan {
        crate::progress_presentation::require_plan_owner(plan)?;
    }
    roster.admit_value(progress)?;
    // The plan has its own owner. The progress and observation contexts describe this route.
    let route_evidence =
        (&progress.engine, &progress.current_work, &progress.current_work_report, &progress.session_context);
    OwnerVisitor::walk(&route_evidence, &mut |owner| *owner == expected)
        .map_err(|_| Error::invalid(culprit_model::t!("collection.invalid_source")))
}

pub fn admit_window_reply(
    roster: &Roster,
    report: &WarehouseWindowReport,
    database: &IncidentDatabaseSelector,
) -> Result<()> {
    roster.admit_value(report)?;
    let database = Some(database.clone());
    let mut blocking = report
        .telemetry
        .iter()
        .flat_map(|telemetry| &telemetry.activity)
        .filter_map(|activity| activity.blocking.as_ref());
    if blocking.any(|blocking| !IncidentDatabaseSelector::matches_target(&database, &blocking.context.target)) {
        return Err(DeliveryProblem::DestinationChanged.error());
    }
    Ok(())
}
