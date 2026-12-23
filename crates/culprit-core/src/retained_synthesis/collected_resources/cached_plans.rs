//! Plan definitions are analyzed inside their authenticated capture, without live metadata or counter joins.
use super::{
    CollectionDescription, DeliveryProblem, EvidenceCapture, ObjectDefinitionRecord, Result, SnapshotDataset,
    SourceObservation, invalid,
};
use crate::retained_synthesis::RetainedAccess;
use crate::telemetry::catalog::BoundPlan;
use crate::{CachedPlanEntry, CachedPlanIdentity, CollectedCachedPlanAnalysis};
use culprit_checks::plan_presentation::cached;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::{Roster, locate_error};

pub fn cached_plans_in(capture: &EvidenceCapture, roster: &Roster) -> Result<CollectedCachedPlanAnalysis> {
    let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } = &capture.source().observation
    else {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    };
    let plans = plans_for(capture.source(), native.dataset)?;
    let (sources, selected) =
        CapturedRows::<ObjectDefinitionRecord>::bind_definitions(capture, native.dataset, |definition, source| {
            Ok((definition, BoundPlan::bind(definition, source)?))
        })?;
    let engine = RetainedAccess::resolve(roster, capture.source().target.engine())?;
    let explain = presenter(engine, plans);
    let entries =
        selected.into_iter().map(|(definition, input)| explain(definition, &input)).collect::<Result<Vec<_>>>()?;
    let report = cached::report(sources, entries);
    Ok(CollectedCachedPlanAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}

/// Same pure native parser and insight owner for authenticated warehouse/local synthesis inputs.
/// This input is not a proof token; public warehouse entry points still require EvidenceCapture.
#[cfg(any(test, feature = "test-support"))]
pub fn explain_cached_plan_original_in(
    source: &CollectionDescription,
    definition: &ObjectDefinitionRecord,
    roster: &Roster,
) -> Result<CachedPlanEntry> {
    captured_plan(source, definition, roster).map(|(_, entry)| entry)
}

/// Keep the source-bound input with its own recomputed presentation. The
/// incident path must not use a different definition or infer its proof anew.
pub(super) fn captured_plan<'a>(
    source: &CollectionDescription,
    definition: &'a ObjectDefinitionRecord,
    roster: &Roster,
) -> Result<(BoundPlan<'a>, CachedPlanEntry)> {
    let observation = &source.observation;
    let dataset = observation.snapshot_dataset().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let plans = plans_for(source, dataset)?;
    if !definition.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let input = BoundPlan::bind(definition, source).map_err(|_| locate_error!(invalid()))?;
    let engine = RetainedAccess::resolve(roster, source.target.engine())?;
    let explain = presenter(engine, plans);
    let entry = explain(definition, &input)?;
    Ok((input, entry))
}

fn plans_for(
    source: &CollectionDescription,
    dataset: SnapshotDataset,
) -> Result<&'static dyn crate::NativeCachedPlans> {
    let plans = crate::engines::native_spec_for_id(&source.target.engine()).cached_plans();
    if dataset.is_portable_retained_plans() || plans.accepts_dataset(dataset) {
        Ok(plans)
    } else {
        Err(DeliveryProblem::UnsupportedSchema.error())
    }
}

fn presenter<'a>(
    engine: RetainedAccess<'a>,
    plans: &'a dyn crate::NativeCachedPlans,
) -> impl Fn(&ObjectDefinitionRecord, &BoundPlan<'_>) -> Result<CachedPlanEntry> + 'a {
    let owner = engine.id();
    let view = cached::Presentation {
        policy: engine.owner().plan_policy(),
        scope: crate::analysis::plan_presentation::scope(engine.roster()),
    };
    move |definition, input| match input {
        BoundPlan::Retained(native) => {
            view.retained(definition, native, CachedPlanIdentity::Native(native.definition.identity.clone()))
        }
        BoundPlan::Statement(statement) => plans.explain_statement(definition, statement, &view, &owner),
        BoundPlan::Unsupported => view.unsupported(definition),
    }
}
