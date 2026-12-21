//! Plan definitions are analyzed inside their authenticated capture, without live metadata or counter joins.
use super::{
    CollectionDescription, DeliveryProblem, EvidenceCapture, ObjectDefinitionRecord, Result, SnapshotDataset,
    SourceObservation, invalid,
};
use crate::retained_synthesis::retained_access::RetainedAccess;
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
    require_plan_dataset(capture.source(), native.dataset)?;
    let (sources, selected) =
        CapturedRows::<ObjectDefinitionRecord>::bind_definitions(capture, native.dataset, |definition, source| {
            Ok((definition, BoundPlan::bind(definition, source)?))
        })?;
    let engine = RetainedAccess::resolve(roster, capture.source().target.engine())?;
    let entries = selected
        .into_iter()
        .map(|(definition, input)| explain_definition(definition, &input, engine))
        .collect::<Result<Vec<_>>>()?;
    let report = cached::report(sources, entries);
    Ok(CollectedCachedPlanAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}

/// Same pure native parser and insight owner for authenticated warehouse/local synthesis inputs.
/// This input is not a proof token; public warehouse entry points still require EvidenceCapture.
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
    require_plan_dataset(source, dataset)?;
    if !definition.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let input = BoundPlan::bind(definition, source).map_err(|_| locate_error!(invalid()))?;
    let engine = RetainedAccess::resolve(roster, source.target.engine())?;
    let entry = explain_definition(definition, &input, engine)?;
    Ok((input, entry))
}

fn require_plan_dataset(source: &CollectionDescription, dataset: SnapshotDataset) -> Result<()> {
    if dataset.is_portable_retained_plans()
        || crate::engines::native_spec_for_id(&source.target.engine()).cached_plans().accepts_dataset(dataset)
    {
        Ok(())
    } else {
        Err(DeliveryProblem::UnsupportedSchema.error())
    }
}

fn explain_definition(
    definition: &ObjectDefinitionRecord,
    input: &BoundPlan<'_>,
    engine: RetainedAccess<'_>,
) -> Result<CachedPlanEntry> {
    let view = cached::Presentation {
        policy: engine.owner().plan_policy(),
        scope: crate::analysis::plan_presentation::scope(engine.roster()),
    };
    let mut native_entry = None;
    crate::native_spec(engine.owner()).cached_plans().explain_statement(
        definition,
        input,
        &view,
        &engine.id(),
        &mut native_entry,
    );
    if let Some(entry) = native_entry {
        return entry;
    }
    match input {
        BoundPlan::Retained(native) => {
            view.retained(definition, native, CachedPlanIdentity::Native(native.definition.identity.clone()))
        }
        BoundPlan::Statement(_) | BoundPlan::Unsupported => view.unsupported(definition),
    }
}
