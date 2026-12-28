//! Plan definitions are analyzed inside their authenticated capture, without live metadata or counter joins.
use super::{
    CollectionDescription, DeliveryProblem, EvidenceCapture, ObjectDefinitionRecord, Result, SnapshotDataset,
    SourceObservation, invalid,
};
use crate::engines::cached_statement::Presentation;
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
    require_cached_plans(native.dataset)?;
    let (sources, selected) =
        CapturedRows::<ObjectDefinitionRecord>::bind_definitions(capture, native.dataset, |definition, source| {
            Ok((definition, BoundPlan::bind(definition, source)?))
        })?;
    let engine = RetainedAccess::resolve(roster, capture.source().target.engine())?;
    let explain = presenter(engine);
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
    captured_plan(source, definition, roster)
}

/// The presentation is computed anew from the definition, whose proofs are compared with its read first.
pub(in crate::retained_synthesis) fn captured_plan(
    source: &CollectionDescription,
    definition: &ObjectDefinitionRecord,
    roster: &Roster,
) -> Result<CachedPlanEntry> {
    let observation = &source.observation;
    let dataset = observation.snapshot_dataset().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    require_cached_plans(dataset)?;
    if !definition.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let input = BoundPlan::bind(definition, source).map_err(|_| locate_error!(invalid()))?;
    let engine = RetainedAccess::resolve(roster, source.target.engine())?;
    presenter(engine)(definition, &input)
}

fn require_cached_plans(dataset: SnapshotDataset) -> Result<()> {
    let holds_some = match dataset {
        SnapshotDataset::Native(own) => own.holds_cached_statements(),
        shared => shared.is_portable_retained_plans(),
    };
    if holds_some { Ok(()) } else { Err(DeliveryProblem::UnsupportedSchema.error()) }
}

fn presenter<'a>(
    engine: RetainedAccess<'a>,
) -> impl Fn(&ObjectDefinitionRecord, &BoundPlan<'_>) -> Result<CachedPlanEntry> + 'a {
    let owner = engine.id();
    let view = Presentation {
        policy: engine.owner().plan_policy(),
        scope: crate::analysis::plan_presentation::scope(engine.roster()),
    };
    move |definition, input| match input {
        BoundPlan::Retained(native) => {
            view.retained(definition, native, CachedPlanIdentity::Native(native.definition.identity.clone()))
        }
        BoundPlan::Statement(statement) => statement.explain(definition, &view, &owner),
        BoundPlan::Unsupported => view.unsupported(definition),
    }
}
