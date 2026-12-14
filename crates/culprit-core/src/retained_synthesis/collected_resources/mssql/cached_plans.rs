//! Plan definitions are analyzed inside their authenticated capture, without live metadata or counter joins.
use super::super::{
    CollectionDescription, DeliveryProblem, EvidenceCapture, ObjectDefinitionRecord, Result, SnapshotDataset,
    SourceObservation, invalid,
};
use crate::retained_synthesis::retained_access::RetainedAccess;
use crate::telemetry::{NativeDataset, catalog::BoundPlan};
use crate::{CachedPlanEntry, CachedPlanIdentity, CollectedCachedPlanAnalysis};
use culprit_checks::plan_presentation::cached;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::{Roster, locate_error};
use culprit_mssql::source_read::relational_input::RelationalInputAnswer;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation;

pub fn cached_plans_in(capture: &EvidenceCapture, roster: &Roster) -> Result<CollectedCachedPlanAnalysis> {
    let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } = &capture.source().observation
    else {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    };
    require_plan_dataset(native.dataset)?;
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

impl BoundPlan<'_> {
    pub(in crate::retained_synthesis) fn retained_plan_incident(
        definition: &ObjectDefinitionRecord,
        source: &CollectionDescription,
        answer: &RelationalInputAnswer,
        roster: &Roster,
    ) -> Result<IncidentExplanation<crate::DerivedIncidentQuery>> {
        let (BoundPlan::Statement(statement), entry) = captured_plan(source, definition, roster)? else {
            return Err(locate_error!(invalid()));
        };
        let view = entry.plan.as_ref().map(|plan| crate::engines::PlanView::resolve(plan, roster)).transpose()?;
        answer.retained_explanation(&statement, view, entry.limitations)
    }
}

/// Keep the source-bound input with its own recomputed presentation. The
/// incident path must not use a different definition or infer its proof anew.
fn captured_plan<'a>(
    source: &CollectionDescription,
    definition: &'a ObjectDefinitionRecord,
    roster: &Roster,
) -> Result<(BoundPlan<'a>, CachedPlanEntry)> {
    let observation = &source.observation;
    let dataset = observation.snapshot_dataset().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    require_plan_dataset(dataset)?;
    if !definition.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let input = BoundPlan::bind(definition, source).map_err(|_| locate_error!(invalid()))?;
    let engine = RetainedAccess::resolve(roster, source.target.engine())?;
    let entry = explain_definition(definition, &input, engine)?;
    Ok((input, entry))
}

fn require_plan_dataset(dataset: SnapshotDataset) -> Result<()> {
    match dataset {
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions))
        | SnapshotDataset::RetainedPlans => Ok(()),
        _ => Err(DeliveryProblem::UnsupportedSchema.error()),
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
    match input {
        BoundPlan::Statement(native) => {
            let (context, statement) = native.statement();
            view.statement(
                definition,
                CachedPlanIdentity::Mssql(context.identity.clone()),
                &statement.payload,
                native.plan(),
                || {
                    #[cfg(any(test, feature = "native-plan-codecs"))]
                    {
                        view.scope
                            .require_codec(&engine.id(), culprit_mssql_portable::plan::CODEC_SHOWPLAN_XML.tag)
                            .map_err(|refusal| culprit_plans::PlanReadError::from(refusal).into_error())?;
                        native.parse_for_report()?.map(crate::facts::mssql::bind_plan).transpose()
                    }
                    #[cfg(not(any(test, feature = "native-plan-codecs")))]
                    Err(culprit_model::EngineRefusal::ParserNotInstalled { id: engine.id() }.into())
                },
            )
        }
        BoundPlan::Retained(native) => {
            view.retained(definition, native, CachedPlanIdentity::Native(native.definition.identity.clone()))
        }
        BoundPlan::Unsupported => view.unsupported(definition),
    }
}
