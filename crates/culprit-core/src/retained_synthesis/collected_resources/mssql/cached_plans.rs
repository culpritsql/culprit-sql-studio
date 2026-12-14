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
use culprit_model::{Roster, locate_error, plan::DefinitionPayload};
use culprit_mssql::source_read::relational_input::RelationalInputAnswer;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation;
use culprit_protocol::query_definitions::NativeRetainedPlan;
use culprit_protocol::{TelemetryStream, reports::cached_plans::CachedPlanPayload};
use std::collections::BTreeSet;

pub fn cached_plans_in(capture: &EvidenceCapture, roster: &Roster) -> Result<CollectedCachedPlanAnalysis> {
    let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } = &capture.source().observation
    else {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    };
    require_plan_dataset(native.dataset)?;
    let inputs = CapturedRows::<ObjectDefinitionRecord>::sources(capture, native.dataset)?;
    let mut keys = BTreeSet::new();
    let mut selected = Vec::new();
    let mut sources = Vec::new();
    for input in inputs {
        input.database()?;
        input.bounds()?;
        sources.push(input.outcome()?);
        for definition in input.into_rows() {
            if !keys.insert((&definition.source, &definition.key)) {
                return Err(locate_error!(invalid()));
            }
            let input = definition.fact.bind_plan(capture.source()).map_err(|_| locate_error!(invalid()))?;
            selected.push((definition, input));
        }
    }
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

impl ObjectDefinitionRecord {
    pub(in crate::retained_synthesis) fn retained_plan_incident(
        &self,
        source: &CollectionDescription,
        answer: &RelationalInputAnswer,
        roster: &Roster,
    ) -> Result<IncidentExplanation<crate::DerivedIncidentQuery>> {
        let (BoundPlan::Statement(statement), entry) = captured_plan(source, self, roster)? else {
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
    if !observation.accepts_snapshot_record(TelemetryStream::ObjectDefinitions, &definition.source)
        || !definition.is_valid()
    {
        return Err(locate_error!(invalid()));
    }
    let input = definition.fact.bind_plan(source).map_err(|_| locate_error!(invalid()))?;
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
    let mut entry = CachedPlanEntry {
        source: definition.source.clone(),
        definition_key: definition.key.clone(),
        definition_version: definition.version.clone(),
        identity: None,
        plan: None,
        limitations: Vec::new(),
    };
    match input {
        BoundPlan::Statement(native) => {
            let (context, statement) = native.statement();
            entry.identity = Some(CachedPlanIdentity::Mssql(context.identity.clone()));
            cached::payload_available(&statement.payload, CachedPlanPayload::Statement, &mut entry);
            let (kind, payload) = native.plan();
            if cached::payload_available(payload, kind, &mut entry) {
                #[cfg(any(test, feature = "native-plan-codecs"))]
                {
                    crate::analysis::plan_presentation::scope(engine.roster())
                        .require_codec(&engine.id(), culprit_mssql_portable::plan::CODEC_SHOWPLAN_XML.tag)
                        .map_err(|refusal| culprit_plans::PlanReadError::from(refusal).into_error())?;
                    let parsed = native.parse().and_then(crate::facts::mssql::bind_plan);
                    cached::parsed(&mut entry, parsed_statement(parsed)?);
                }
                #[cfg(not(any(test, feature = "native-plan-codecs")))]
                return Err(culprit_model::EngineRefusal::ParserNotInstalled { id: engine.id() }.into());
            }
        }
        BoundPlan::Retained(native) => {
            entry.identity = Some(CachedPlanIdentity::Native(native.definition.identity.clone()));
            if cached::payload_available(&native.definition.plan, CachedPlanPayload::RetainedPlan, &mut entry) {
                cached::parsed(&mut entry, parsed_native(native, engine)?);
            }
        }
        BoundPlan::Unsupported => {}
    }
    cached::present(entry, engine.owner().plan_policy(), culprit_portable_roster::PLAN_REGISTRATIONS)
}

#[cfg(any(test, feature = "native-plan-codecs"))]
fn parsed_statement(parsed: Result<Plan>) -> Result<Option<Plan>> {
    match parsed {
        Ok(plan) => Ok(Some(plan)),
        Err(error) if error.detail == Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)) => {
            Err(error)
        }
        Err(_) => Ok(None),
    }
}

fn parsed_native(native: &NativeRetainedPlan, engine: RetainedAccess<'_>) -> Result<Option<Plan>> {
    let DefinitionPayload::Available { text, .. } = &native.definition.plan else { return Ok(None) };
    crate::analysis::plan_presentation::scope(engine.roster()).read_cache_definition(text, &engine.id())
}
