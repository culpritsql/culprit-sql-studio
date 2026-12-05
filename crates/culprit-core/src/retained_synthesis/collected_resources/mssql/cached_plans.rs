//! Plan definitions are analyzed inside their authenticated capture, without live metadata or counter joins.
use super::super::*;
use crate::retained_synthesis::retained_access::RetainedAccess;
use crate::telemetry::MssqlDataset;
use crate::{
    CachedPlanEntry, CachedPlanIdentity, CachedPlanLimit, CachedPlanLimitation, CachedPlanPayload, CachedPlanReport,
    CollectedCachedPlanAnalysis, Plan, PlanKind, format, locate_error, plan_facts::RelationalInputKind,
};
use crate::{Roster, engines::PlanView};
use culprit_core::analysis::plan_presentation::PlanInput;
use std::collections::BTreeSet;

#[cfg(any(test, feature = "test-support"))]
pub fn cached_plans(capture: &EvidenceCapture) -> Result<CollectedCachedPlanAnalysis> {
    cached_plans_impl(capture, Some(&culprit_portable_roster::builtin_roster()))
}

pub fn cached_plans_in(capture: &EvidenceCapture, roster: &Roster) -> Result<CollectedCachedPlanAnalysis> {
    cached_plans_impl(capture, Some(roster))
}

fn cached_plans_impl(capture: &EvidenceCapture, roster: Option<&Roster>) -> Result<CollectedCachedPlanAnalysis> {
    let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } = &capture.source().observation
    else {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    };
    if !matches!(
        native.dataset,
        SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions) | SnapshotDataset::RetainedPlans
    ) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let inputs = CapturedState::sources_for(capture, native.dataset, EvidenceFamily::ObjectDefinitions)?;
    let mut keys = BTreeSet::new();
    let mut selected = Vec::new();
    let mut sources = Vec::new();
    for input in inputs {
        input.database()?;
        input.bounds()?;
        let definitions = input.definitions()?;
        sources.push(input.outcome(definitions.len())?);
        for definition in definitions {
            if !keys.insert((&definition.source, &definition.key)) {
                return Err(locate_error!(invalid()));
            }
            validate_definition(capture.source(), native.dataset, definition)?;
            selected.push(definition);
        }
    }
    let engine = RetainedAccess::resolve(roster, capture.source().target.engine())?;
    let mut entries = selected
        .into_iter()
        .map(|definition| explain_definition(capture.source(), native.dataset, definition, engine))
        .collect::<Result<Vec<_>>>()?;
    entries.sort_by(|left, right| {
        (&left.source, &left.definition_key, &left.definition_version).cmp(&(
            &right.source,
            &right.definition_key,
            &right.definition_version,
        ))
    });
    let report = CachedPlanReport {
        sources,
        title: crate::t!("engine.cached_plans.title"),
        summary: crate::t!("engine.cached_plans.summary", count = format::count(entries.len() as f64)),
        limitations: vec![crate::t!("engine.cached_plans.limitation.population")],
        entries,
    };
    Ok(CollectedCachedPlanAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report,
    })
}

/// Same pure native parser and insight owner for authenticated warehouse/local synthesis inputs.
/// This input is not a proof token; public warehouse entry points still require EvidenceCapture.
#[cfg(any(test, feature = "test-support"))]
pub fn explain_cached_plan_original(
    source: &CollectionDescription,
    dataset: SnapshotDataset,
    definition: &ObjectDefinitionRecord,
) -> Result<CachedPlanEntry> {
    explain_cached_plan_original_impl(source, dataset, definition, Some(&culprit_portable_roster::builtin_roster()))
}

pub fn explain_cached_plan_original_in(
    source: &CollectionDescription,
    dataset: SnapshotDataset,
    definition: &ObjectDefinitionRecord,
    roster: &Roster,
) -> Result<CachedPlanEntry> {
    explain_cached_plan_original_impl(source, dataset, definition, Some(roster))
}

fn explain_cached_plan_original_impl(
    source: &CollectionDescription,
    dataset: SnapshotDataset,
    definition: &ObjectDefinitionRecord,
    roster: Option<&Roster>,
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
            SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions),
        )
        | (
            ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlRetainedPlan(_))),
            SnapshotDataset::RetainedPlans,
        ) => require_mssql(source)?,
        (
            ObjectDefinitionFact::RetainedPlan(native),
            SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions) | SnapshotDataset::RetainedPlans,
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
            SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions),
        ) => {
            entry.identity = Some(CachedPlanIdentity::Mssql(native.context.identity.clone()));
            payload_available(&native.statement.payload, CachedPlanPayload::Statement, &mut entry);
            if payload_available(&native.estimated_plan.payload, CachedPlanPayload::EstimatedPlan, &mut entry) {
                #[cfg(any(test, feature = "native-plan-codecs"))]
                {
                    engine.require_parser("showplan-xml")?;
                    attach_mssql(&mut entry, || {
                        culprit_core::analysis::mssql_plan_capture::parse_cached_definition(native, source)
                    })?;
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
            payload_available(&native.statement.payload, CachedPlanPayload::Statement, &mut entry);
            if payload_available(&native.batch_plan.payload, CachedPlanPayload::RetainedPlan, &mut entry) {
                #[cfg(any(test, feature = "native-plan-codecs"))]
                {
                    engine.require_parser("showplan-xml")?;
                    attach_mssql(&mut entry, || {
                        culprit_core::analysis::mssql_plan_capture::parse_retained_definition(native, source)
                    })?;
                }
                #[cfg(not(any(test, feature = "native-plan-codecs")))]
                return Err(culprit_model::EngineRefusal::ParserNotInstalled { id: source.target.engine() }.into());
            }
        }
        (
            ObjectDefinitionFact::RetainedPlan(native),
            SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions) | SnapshotDataset::RetainedPlans,
        ) => {
            entry.identity = Some(CachedPlanIdentity::Native(native.definition.identity.clone()));
            if payload_available(&native.definition.plan, CachedPlanPayload::RetainedPlan, &mut entry) {
                attach_native(&mut entry, native, engine)?;
            }
        }
        _ => add_limit(&mut entry, CachedPlanLimit::UnsupportedDefinition),
    }
    if let Some(plan) = &mut entry.plan {
        plan.facts_mut().constants_redacted = true;
        let policy = engine.admitted_owner()?.plan_policy();
        use culprit_plans::insights::{PlanInsights, coverage_note_in};
        let input = PlanInput::from_view(PlanView::open(plan, policy)?);
        let insights = PlanInsights {
            scan_context: Some(false),
            items: culprit_core::analysis::plan_presentation::insights_in(input)?.items,
            note: coverage_note_in(input.portable()),
        };
        plan.edit_portable(|plan| {
            plan.insights = Some(insights);
            Ok(())
        })?;
        // A captured definition has no current schema, indexes or settings. Withhold executable changes.
        crate::retained_synthesis::archived_advice::withhold_plan_sql(plan);
        let view = culprit_core::analysis::plan_presentation::plan_view_resolved(PlanView::open(plan, policy)?)?;
        plan.edit_portable(|plan| {
            plan.view = Some(view);
            plan.raw = None;
            plan.statement = None;
            Ok(())
        })?;
        if plan.kind != PlanKind::Actual {
            add_limit(&mut entry, CachedPlanLimit::MissingActualMeasurements);
        }
        if entry.plan.as_ref().is_some_and(has_unknown_input) {
            add_limit(&mut entry, CachedPlanLimit::UnknownRelationalInput);
        }
        add_limit(&mut entry, CachedPlanLimit::MissingCurrentPrerequisites);
    }
    Ok(entry)
}

fn require_mssql(source: &CollectionDescription) -> Result<()> {
    if source.target.engine() != crate::engine_ids::MSSQL {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

fn payload_available(payload: &DefinitionPayload, field: CachedPlanPayload, entry: &mut CachedPlanEntry) -> bool {
    match payload {
        DefinitionPayload::Available { .. } => true,
        DefinitionPayload::Unavailable { reason } => {
            add_limit(entry, CachedPlanLimit::PayloadUnavailable { payload: field, reason: *reason });
            false
        }
    }
}

#[cfg(any(test, feature = "native-plan-codecs"))]
fn attach_mssql(entry: &mut CachedPlanEntry, parse: impl FnOnce() -> Result<Plan>) -> Result<()> {
    match parse() {
        Ok(plan) => entry.plan = Some(plan),
        Err(error) if error.detail == Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)) => {
            return Err(error);
        }
        Err(_) => add_limit(entry, CachedPlanLimit::UnusablePlan),
    }
    Ok(())
}

fn attach_native(entry: &mut CachedPlanEntry, native: &NativeRetainedPlan, engine: RetainedAccess<'_>) -> Result<()> {
    let DefinitionPayload::Available { text, .. } = &native.definition.plan else { return Ok(()) };
    let Some(format) = engine.detect(text)? else {
        add_limit(entry, CachedPlanLimit::UnusablePlan);
        return Ok(());
    };
    // A generic batch XML has no SQL Server statement-offset context. Its heaviest statement cannot stand in for
    // this native definition; the source-owned SQL Server definition above supplies strict selection instead.
    if format.tag == "showplan-xml" {
        add_limit(entry, CachedPlanLimit::UnusablePlan);
        return Ok(());
    }
    match engine.parse(text)? {
        Some(plan) => entry.plan = Some(plan),
        None => add_limit(entry, CachedPlanLimit::UnusablePlan),
    }
    Ok(())
}

fn has_unknown_input(plan: &Plan) -> bool {
    plan.nodes().iter().any(|node| {
        node.facts().relational_input.is_some_and(|input| input.qualified_kind() == RelationalInputKind::Unknown)
    })
}

fn add_limit(entry: &mut CachedPlanEntry, reason: CachedPlanLimit) {
    if entry.limitations.iter().any(|limit| limit.reason == reason) {
        return;
    }
    let explanation = match reason {
        CachedPlanLimit::UnsupportedDefinition => crate::t!("engine.cached_plans.limit.unsupported"),
        CachedPlanLimit::PayloadUnavailable { payload, reason } => {
            let payload = match payload {
                CachedPlanPayload::Statement => crate::t!("engine.cached_plans.payload.statement"),
                CachedPlanPayload::EstimatedPlan => crate::t!("engine.cached_plans.payload.estimated"),
                CachedPlanPayload::RetainedPlan => crate::t!("engine.cached_plans.payload.retained"),
            };
            crate::t!("engine.cached_plans.limit.payload", payload = payload, reason = payload_reason(reason))
        }
        CachedPlanLimit::UnusablePlan => crate::t!("engine.cached_plans.limit.unusable"),
        CachedPlanLimit::MissingActualMeasurements => crate::t!("engine.cached_plans.limit.actual"),
        CachedPlanLimit::UnknownRelationalInput => crate::t!("engine.cached_plans.limit.input"),
        CachedPlanLimit::MissingCurrentPrerequisites => crate::t!("engine.cached_plans.limit.prerequisites"),
    };
    entry.limitations.push(CachedPlanLimitation { reason, explanation });
}

fn payload_reason(reason: PayloadUnavailable) -> String {
    match reason {
        PayloadUnavailable::Missing => crate::t!("engine.cached_plans.reason.missing"),
        PayloadUnavailable::Restricted => crate::t!("engine.cached_plans.reason.restricted"),
        PayloadUnavailable::Encrypted => crate::t!("engine.cached_plans.reason.encrypted"),
        PayloadUnavailable::Oversized => crate::t!("engine.cached_plans.reason.oversized"),
        PayloadUnavailable::RedactionFailed => crate::t!("engine.cached_plans.reason.redaction"),
        PayloadUnavailable::NotCollected => crate::t!("engine.cached_plans.reason.not_collected"),
        PayloadUnavailable::SourceUnavailable => crate::t!("engine.cached_plans.reason.source"),
    }
}
