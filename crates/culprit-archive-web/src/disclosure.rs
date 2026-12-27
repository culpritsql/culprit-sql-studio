//! Archive authentication permits archive reads. It supplies no live query grant.

use culprit_core::WarehouseDefinitionArtifact;
use culprit_model::plan::WireShape;
use culprit_model::{
    EngineId, EngineRefusal, OwnerVisitor, OwnerWalkError, Roster,
    error::{Error, Result},
    error_detail::DeliveryProblem,
};
use culprit_plans::export::{export_published_diff_in, export_published_plan_in};
use culprit_portable_roster::BuiltinPlan as Plan;

use crate::{ExportDiffBody, ExportPlanBody, decode_plan_pair, exported_at, plan_scope};

pub(crate) fn plan(plan: &Plan, roster: &Roster) -> Result<Plan> {
    culprit_plans::redact_plan_in(plan, plan_scope(roster))
}

pub(crate) fn artifact_plans(
    artifacts: &mut [WarehouseDefinitionArtifact],
    owner: &EngineId,
    roster: &Roster,
) -> Result<()> {
    roster.require(owner)?;
    for stored in artifacts.iter_mut().filter_map(|artifact| artifact.plan.as_deref_mut()) {
        if stored.engine_id() != owner {
            return Err(EngineRefusal::InvalidSource.into());
        }
        *stored = plan(stored, roster)?;
    }
    Ok(())
}

pub(crate) fn export_plan(request: ExportPlanBody, roster: &Roster) -> Result<culprit_model::plan::export::ExportFile> {
    let scope = plan_scope(roster);
    let plan = scope.rebuild_returned(WireShape::returned(request.plan.get())?)?;
    export_published_plan_in(&plan, &request.title, request.format, request.options, &exported_at(), scope)
}

pub(crate) fn export_diff(request: ExportDiffBody, roster: &Roster) -> Result<culprit_model::plan::export::ExportFile> {
    let scope = plan_scope(roster);
    let [before_plan, after_plan] = decode_plan_pair(&scope, &request.a, &request.b)?;
    export_published_diff_in(
        (&before_plan, &request.name_a),
        (&after_plan, &request.name_b),
        request.format,
        &request.options,
        &exported_at(),
        scope,
    )
}

/// The tables and indexes of a window, masked as in a shared scan. `originals` are the engines whose captures it shows.
pub(crate) fn schema(
    schema: &mut culprit_core::WindowSchemaCatalog,
    roster: &Roster,
    originals: &[EngineId],
) -> Result<()> {
    for owner in owners(&*schema, roster, originals)? {
        schema.redact_for_sharing(owner.grammar());
    }
    Ok(())
}

/// The engines whose grammars mask a value: those that it names, else those of the report around it, else every one.
fn owners<T: culprit_model::EngineOwners<EngineId>>(
    value: &T,
    roster: &Roster,
    around: &[EngineId],
) -> Result<Vec<culprit_model::Engine>> {
    let claimed = collect_claimed_engines(value)?;
    let named = if claimed.is_empty() { around } else { claimed.as_slice() };
    if !named.is_empty() {
        return named.iter().map(|id| roster.require(id)).collect();
    }
    let all: Vec<_> = roster.engines().collect();
    if all.is_empty() { Err(EngineRefusal::InvalidSource.into()) } else { Ok(all) }
}

pub(super) fn verify_blocking_targets(
    report: &culprit_core::WarehouseWindowReport,
    database: &culprit_protocol::IncidentDatabaseSelector,
) -> Result<()> {
    let expected = Some(database.clone());
    let blocking = report
        .telemetry
        .iter()
        .flat_map(|telemetry| &telemetry.activity)
        .filter_map(|activity| activity.blocking.as_ref());
    for evidence in blocking {
        if !culprit_protocol::IncidentDatabaseSelector::matches_target(&expected, &evidence.context.target) {
            return Err(DeliveryProblem::DestinationChanged.error());
        }
    }
    Ok(())
}

pub(crate) fn collect_claimed_engines<T: culprit_model::EngineOwners<EngineId>>(value: &T) -> Result<Vec<EngineId>> {
    let mut engines = Vec::new();
    OwnerVisitor::walk(value, &mut |id| {
        if !engines.contains(id) {
            engines.push(id.clone());
        }
        true
    })
    .map_err(|err| match err {
        OwnerWalkError::DepthLimit => Error::from(EngineRefusal::DepthLimit),
        OwnerWalkError::Refused | OwnerWalkError::InvalidContext | OwnerWalkError::ClaimLimit => {
            EngineRefusal::InvalidSource.into()
        }
    })?;
    Ok(engines)
}

/// Enforce roster admission, destination database consistency, and grammar-aware incident SQL/message redaction
/// before `/api/archive/incident` or `/api/archive/window` publishes an [`culprit_core::IncidentReadReport`] (`A6`).
pub(crate) fn incident_report(
    report: &mut culprit_core::IncidentReadReport,
    expected_database: &culprit_protocol::IncidentDatabaseSelector,
    roster: &Roster,
    fallback_engines: &[EngineId],
) -> Result<()> {
    roster.admit_value(&*report)?;
    if &report.database != expected_database {
        return Err(DeliveryProblem::DestinationChanged.error());
    }
    for incident in &report.incidents {
        if let Some(database) = &incident.database
            && database != expected_database
        {
            return Err(DeliveryProblem::DestinationChanged.error());
        }
    }
    for incident in &mut report.incidents {
        for owner in owners(&*incident, roster, fallback_engines)? {
            incident.redact_for_sharing(owner.grammar())?;
        }
    }
    Ok(())
}
