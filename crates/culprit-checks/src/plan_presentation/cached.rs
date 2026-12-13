//! Interpret a captured definition in isolation. Parser selection and native
//! statement identity come from the capture's validated owner.
use super::{PlanInput, insights_in, plan_view_resolved};
use culprit_model::{
    EngineId, EngineOwners, PlanPolicy, Result, SourceOutcome,
    engine_access::PlanView,
    i18n::{Message, MessageValue},
    message,
    plan::{
        DefinitionPayload, NativePlanFacts, PayloadUnavailable, PlanKind, PlanRegistration, PlanWire,
        facts::RelationalInputKind,
    },
};
use culprit_plans::insights::{PlanInsights, coverage_note_in};
use culprit_protocol::reports::cached_plans::{
    CachedPlanEntry, CachedPlanLimit, CachedPlanLimitation, CachedPlanPayload, CachedPlanReport,
};

pub fn report<I, P>(sources: Vec<SourceOutcome>, mut entries: Vec<CachedPlanEntry<I, P>>) -> CachedPlanReport<I, P> {
    entries.sort_by(|left, right| {
        (&left.source, &left.definition_key, &left.definition_version).cmp(&(
            &right.source,
            &right.definition_key,
            &right.definition_version,
        ))
    });
    CachedPlanReport {
        sources,
        title: message!("engine.cached_plans.title").into(),
        summary: message!("engine.cached_plans.summary", count = MessageValue::Count(entries.len() as f64)).into(),
        limitations: vec![message!("engine.cached_plans.limitation.population").into()],
        entries,
    }
}

/// Missing payloads retain the reader's exact reason, independently of parser availability.
pub fn payload_available<I, P>(
    payload: &DefinitionPayload,
    field: CachedPlanPayload,
    entry: &mut CachedPlanEntry<I, P>,
) -> bool {
    match payload {
        DefinitionPayload::Available { .. } => true,
        DefinitionPayload::Unavailable { reason } => {
            add_limit(entry, CachedPlanLimit::PayloadUnavailable { payload: field, reason: *reason });
            false
        }
    }
}

/// A parse attempt is distinct from a missing payload. Record this at the
/// point where the source-specific parser returned its result.
pub fn parsed<I, P>(entry: &mut CachedPlanEntry<I, P>, plan: Option<P>) {
    if plan.is_none() {
        add_limit(entry, CachedPlanLimit::UnusablePlan);
    }
    entry.plan = plan;
}

/// The lack of a current database context always withholds executable changes.
pub fn present<I, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    mut entry: CachedPlanEntry<I, PlanWire<F>>,
    policy: PlanPolicy,
    registrations: &[PlanRegistration<F, E>],
) -> Result<CachedPlanEntry<I, PlanWire<F>>> {
    if let Some(plan) = &mut entry.plan {
        plan.facts_mut().constants_redacted = true;
        let input = PlanInput::from_view(PlanView::open(plan, policy)?);
        let insights = PlanInsights {
            scan_context: Some(false),
            items: insights_in(input, registrations)?.items,
            note: coverage_note_in(input.portable()),
        };
        plan.edit_portable(|plan| {
            plan.insights = Some(insights);
            Ok(())
        })?;
        // A captured definition has no current schema, indexes or settings. Withhold executable changes.
        culprit_protocol::synthesis_archived_advice::withhold_plan_sql(plan);
        let view = plan_view_resolved(PlanView::open(plan, policy)?, registrations)?;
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
    } else if entry.identity.is_none() {
        add_limit(&mut entry, CachedPlanLimit::UnsupportedDefinition);
    }
    Ok(entry)
}

fn has_unknown_input<F: NativePlanFacts>(plan: &PlanWire<F>) -> bool {
    plan.nodes().iter().any(|node| {
        node.facts().relational_input.is_some_and(|input| input.qualified_kind() == RelationalInputKind::Unknown)
    })
}

fn add_limit<I, P>(entry: &mut CachedPlanEntry<I, P>, reason: CachedPlanLimit) {
    if entry.limitations.iter().any(|limit| limit.reason == reason) {
        return;
    }
    let explanation = match reason {
        CachedPlanLimit::UnsupportedDefinition => message!("engine.cached_plans.limit.unsupported"),
        CachedPlanLimit::PayloadUnavailable { payload, reason } => payload_unavailable_explanation(payload, reason),
        CachedPlanLimit::UnusablePlan => message!("engine.cached_plans.limit.unusable"),
        CachedPlanLimit::MissingActualMeasurements => message!("engine.cached_plans.limit.actual"),
        CachedPlanLimit::UnknownRelationalInput => message!("engine.cached_plans.limit.input"),
        CachedPlanLimit::MissingCurrentPrerequisites => message!("engine.cached_plans.limit.prerequisites"),
    };
    entry.limitations.push(CachedPlanLimitation { reason, explanation: explanation.into() });
}

/// Localized explanation for one unavailable cached-plan definition payload.
fn payload_unavailable_explanation(payload: CachedPlanPayload, reason: PayloadUnavailable) -> Message {
    let payload_label = match payload {
        CachedPlanPayload::Statement => message!("engine.cached_plans.payload.statement"),
        CachedPlanPayload::EstimatedPlan => message!("engine.cached_plans.payload.estimated"),
        CachedPlanPayload::RetainedPlan => message!("engine.cached_plans.payload.retained"),
    };
    message!("engine.cached_plans.limit.payload", payload = payload_label, reason = payload_reason(reason))
}

/// Localized reason string for a [`PayloadUnavailable`] code on a captured plan.
fn payload_reason(reason: PayloadUnavailable) -> Message {
    match reason {
        PayloadUnavailable::Missing => message!("engine.cached_plans.reason.missing"),
        PayloadUnavailable::Restricted => message!("engine.cached_plans.reason.restricted"),
        PayloadUnavailable::Encrypted => message!("engine.cached_plans.reason.encrypted"),
        PayloadUnavailable::Oversized => message!("engine.cached_plans.reason.oversized"),
        PayloadUnavailable::RedactionFailed => message!("engine.cached_plans.reason.redaction"),
        PayloadUnavailable::NotCollected => message!("engine.cached_plans.reason.not_collected"),
        PayloadUnavailable::SourceUnavailable => message!("engine.cached_plans.reason.source"),
    }
}
