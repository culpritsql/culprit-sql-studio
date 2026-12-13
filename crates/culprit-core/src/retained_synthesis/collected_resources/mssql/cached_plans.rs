//! Plan definitions are analyzed inside their authenticated capture, without live metadata or counter joins.
use super::super::{
    CollectionDescription, DeliveryProblem, EvidenceCapture, NativeRetainedPlan, ObjectDefinitionFact,
    ObjectDefinitionRecord, Result, SnapshotDataset, SourceObservation, invalid,
};
use crate::retained_synthesis::retained_access::RetainedAccess;
use crate::telemetry::NativeDataset;
use crate::{CachedPlanEntry, CachedPlanIdentity, CollectedCachedPlanAnalysis};
use culprit_checks::plan_presentation::cached;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::{Roster, locate_error, plan::DefinitionPayload};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::query_definitions::NativeDefinitionIdentity;
use culprit_protocol::reports::cached_plans::CachedPlanPayload;
use std::collections::BTreeSet;

pub fn cached_plans_in(capture: &EvidenceCapture, roster: &Roster) -> Result<CollectedCachedPlanAnalysis> {
    let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } = &capture.source().observation
    else {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    };
    if !matches!(
        native.dataset,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)) | SnapshotDataset::RetainedPlans
    ) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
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
            validate_definition(capture.source(), native.dataset, definition)?;
            selected.push(definition);
        }
    }
    let engine = RetainedAccess::resolve(roster, capture.source().target.engine())?;
    let entries = selected
        .into_iter()
        .map(|definition| explain_definition(capture.source(), native.dataset, definition, engine))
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
    dataset: SnapshotDataset,
    definition: &ObjectDefinitionRecord,
    roster: &Roster,
) -> Result<CachedPlanEntry> {
    validate_definition(source, dataset, definition)?;
    let engine = RetainedAccess::resolve(roster, source.target.engine())?;
    explain_definition(source, dataset, definition, engine)
}

fn validate_definition(
    source: &CollectionDescription,
    dataset: SnapshotDataset,
    definition: &ObjectDefinitionRecord,
) -> Result<()> {
    use crate::facts::{EngineFact, MssqlFact};
    if !definition.fact.native_plan_proofs_match(source) {
        return Err(locate_error!(invalid()));
    }
    match (&definition.fact, dataset) {
        (
            ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlCachedDefinition(_))),
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)),
        )
        | (
            ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlRetainedPlan(_))),
            SnapshotDataset::RetainedPlans,
        ) => require_mssql(source)?,
        (
            ObjectDefinitionFact::RetainedPlan(native),
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions))
            | SnapshotDataset::RetainedPlans,
        ) if native.definition.id != native.definition.identity.definition_id(source)? => {
            return Err(locate_error!(invalid()));
        }
        _ => {}
    }
    Ok(())
}

fn explain_definition(
    source: &CollectionDescription,
    dataset: SnapshotDataset,
    definition: &ObjectDefinitionRecord,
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
    match (&definition.fact, dataset) {
        (
            ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCachedDefinition(native),
            )),
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)),
        ) => {
            entry.identity = Some(CachedPlanIdentity::Mssql(native.context.identity.clone()));
            cached::payload_available(&native.statement.payload, CachedPlanPayload::Statement, &mut entry);
            if cached::payload_available(&native.estimated_plan.payload, CachedPlanPayload::EstimatedPlan, &mut entry) {
                #[cfg(any(test, feature = "native-plan-codecs"))]
                {
                    engine.require_parser("showplan-xml")?;
                    cached::parsed(
                        &mut entry,
                        parsed_statement(culprit_core::analysis::mssql_plan_capture::parse_cached_definition(
                            native, source,
                        ))?,
                    );
                }
                #[cfg(not(any(test, feature = "native-plan-codecs")))]
                return Err(culprit_model::EngineRefusal::ParserNotInstalled { id: source.target.engine() }.into());
            }
        }
        (
            ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlRetainedPlan(
                native,
            ))),
            SnapshotDataset::RetainedPlans,
        ) => {
            entry.identity = Some(CachedPlanIdentity::Mssql(native.context.identity.clone()));
            cached::payload_available(&native.statement.payload, CachedPlanPayload::Statement, &mut entry);
            if cached::payload_available(&native.batch_plan.payload, CachedPlanPayload::RetainedPlan, &mut entry) {
                #[cfg(any(test, feature = "native-plan-codecs"))]
                {
                    engine.require_parser("showplan-xml")?;
                    cached::parsed(
                        &mut entry,
                        parsed_statement(culprit_core::analysis::mssql_plan_capture::parse_retained_definition(
                            native, source,
                        ))?,
                    );
                }
                #[cfg(not(any(test, feature = "native-plan-codecs")))]
                return Err(culprit_model::EngineRefusal::ParserNotInstalled { id: source.target.engine() }.into());
            }
        }
        (
            ObjectDefinitionFact::RetainedPlan(native),
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions))
            | SnapshotDataset::RetainedPlans,
        ) => {
            entry.identity = Some(CachedPlanIdentity::Native(native.definition.identity.clone()));
            if cached::payload_available(&native.definition.plan, CachedPlanPayload::RetainedPlan, &mut entry) {
                cached::parsed(&mut entry, parsed_native(native, engine)?);
            }
        }
        _ => {}
    }
    cached::present(entry, engine.owner().plan_policy(), culprit_portable_roster::PLAN_REGISTRATIONS)
}

fn require_mssql(source: &CollectionDescription) -> Result<()> {
    if source.target.engine() != culprit_portable_roster::engine_ids::MSSQL {
        return Err(locate_error!(invalid()));
    }
    Ok(())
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
    let Some(format) = engine.detect(text)? else { return Ok(None) };
    // A generic batch has no SQL Server statement-offset proof. Its heaviest statement
    // cannot stand in for the selected definition.
    if format.tag == "showplan-xml" {
        return Ok(None);
    }
    engine.parse(text)
}
