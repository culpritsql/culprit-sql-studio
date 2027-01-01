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
use culprit_plans::PlanScope;
use culprit_plans::insights::{PlanInsights, coverage_note_in};
use culprit_protocol::query_definitions::{NativeRetainedPlan, ObjectDefinitionRecord};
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

/// Both native statements and portable retained plans use this capture's
/// admitted policy. Only a supplied payload may invoke a parser.
pub struct Presentation<'a, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static> {
    pub policy: PlanPolicy,
    pub scope: PlanScope<'a, F, E>,
}

impl<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static> Presentation<'_, F, E> {
    pub fn statement<I>(
        &self,
        original: &ObjectDefinitionRecord<impl Sized>,
        identity: I,
        statement: &DefinitionPayload,
        (kind, payload): (CachedPlanPayload, &DefinitionPayload),
        read: impl FnOnce() -> Result<Option<PlanWire<F>>>,
    ) -> Result<CachedPlanEntry<I, PlanWire<F>>> {
        let mut entry = entry(original, Some(identity));
        let _ = available(statement, CachedPlanPayload::Statement, &mut entry);
        if available(payload, kind, &mut entry).is_some() {
            parsed(&mut entry, read()?);
        }
        present(entry, self.policy, self.scope.registrations)
    }

    pub fn retained<I>(
        &self,
        original: &ObjectDefinitionRecord<impl Sized>,
        plan: &NativeRetainedPlan,
        identity: I,
    ) -> Result<CachedPlanEntry<I, PlanWire<F>>> {
        let definition = &plan.definition;
        let mut entry = entry(original, Some(identity));
        if let Some(text) = available(&definition.plan, CachedPlanPayload::RetainedPlan, &mut entry) {
            parsed(&mut entry, self.scope.read_cache_definition(text, &self.policy.id())?);
        }
        present(entry, self.policy, self.scope.registrations)
    }

    pub fn unsupported<I>(
        &self,
        original: &ObjectDefinitionRecord<impl Sized>,
    ) -> Result<CachedPlanEntry<I, PlanWire<F>>> {
        present(entry(original, None), self.policy, self.scope.registrations)
    }
}

fn entry<I, P>(original: &ObjectDefinitionRecord<impl Sized>, identity: Option<I>) -> CachedPlanEntry<I, P> {
    CachedPlanEntry {
        source: original.source.clone(),
        definition_key: original.key.clone(),
        definition_version: original.version.clone(),
        identity,
        plan: None,
        limitations: Vec::new(),
    }
}

/// Missing payloads retain the reader's exact reason, independently of parser availability.
fn available<'a, I, P>(
    payload: &'a DefinitionPayload,
    field: CachedPlanPayload,
    entry: &mut CachedPlanEntry<I, P>,
) -> Option<&'a str> {
    match payload {
        DefinitionPayload::Available { text, .. } => Some(text),
        DefinitionPayload::Unavailable { reason } => {
            add_limit(entry, CachedPlanLimit::PayloadUnavailable { payload: field, reason: *reason });
            None
        }
    }
}

/// A parse attempt is distinct from a missing payload. Record this at the
/// point where the source-specific parser returned its result.
fn parsed<I, P>(entry: &mut CachedPlanEntry<I, P>, plan: Option<P>) {
    if plan.is_none() {
        add_limit(entry, CachedPlanLimit::UnusablePlan);
    }
    entry.plan = plan;
}

/// The lack of a current database context always withholds executable changes.
fn present<I, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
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
        PayloadUnavailable::KeptInOriginal => message!("engine.cached_plans.reason.in_original"),
        PayloadUnavailable::NotInTime => message!("engine.cached_plans.reason.not_in_time"),
        PayloadUnavailable::BeingChanged => message!("engine.cached_plans.reason.being_changed"),
        PayloadUnavailable::SeveralStatements => message!("engine.cached_plans.reason.several_statements"),
        PayloadUnavailable::SessionMovedOn => message!("engine.cached_plans.reason.session_moved_on"),
        PayloadUnavailable::NotUnderstood => message!("engine.cached_plans.reason.not_understood"),
    }
}

#[cfg(test)]
mod tests;
