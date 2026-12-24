//! SQL Server retained relational-input and parameter-context plan insight explanation synthesis.
use std::collections::BTreeSet;

use crate::{
    plan_cache::{definitions::MssqlRetainedPlanDefinition, runtime::CachedStatementContext},
    plan_capture::StoredStatement,
    source_read::relational_input::{RelationalInputAnswer, RelationalInputSelection},
};
use culprit_model::{
    PlanRuleId, Result,
    engine_access::PlanView,
    error_detail::DeliveryProblem,
    i18n::Message,
    message,
    plan::{NativePlanFacts, PlanInsight, PortablePlan, PortablePlanRule, facts::RelationalInputKind},
};
use culprit_mssql_portable::plan::{MssqlPlanRule, RetainedParameterMechanism, retained_parameter_mechanism};
use culprit_protocol::{
    derived_diagnosis::{DerivedIncidentQuery, DerivedQueryIdentity, explanation::IncidentExplanation},
    reports::cached_plans::CachedPlanLimitation,
};

impl RelationalInputAnswer {
    /// A later cache entry supplies context and a candidate, never the affected
    /// request's executing plan. Its native statement is already bound to the
    /// original source and both proofs, even if its payload could not be parsed.
    pub fn retained_explanation<Session, F: NativePlanFacts>(
        &self,
        statement: &StoredStatement<'_>,
        view: Option<PlanView<'_, F>>,
        limitations: Vec<CachedPlanLimitation>,
    ) -> Result<IncidentExplanation<DerivedIncidentQuery<Session, CachedStatementContext>>> {
        let native = statement.retained_definition()?;
        let RelationalInputSelection::Observed { observation, .. } = &self.selection else {
            return Err(DeliveryProblem::Integrity.error());
        };
        if !observation.belongs_to(&self.result)
            || RelationalInputSelection::from_retained(&self.current_cache, observation, native)? != self.selection
        {
            return Err(DeliveryProblem::Integrity.error());
        }
        let mut explanation = IncidentExplanation::default();
        for limitation in limitations {
            explanation.add_limitation(limitation.explanation.into_message());
        }
        let Some(view) = view else { return Ok(explanation) };
        if view.id() != crate::ID {
            return Err(DeliveryProblem::Integrity.error());
        }

        let plan = view.wire().portable();
        let qualified = qualified_inputs(native, plan);
        let parameter = native.parameter_context_proof.as_ref().and_then(|_| retained_parameter_mechanism(view));
        if qualified.is_empty() && parameter.is_none() {
            return Ok(explanation);
        }

        let items = plan.insights.as_ref().map(|insights| insights.items.as_slice()).unwrap_or_default();
        explain_insights(&mut explanation, items, &qualified, parameter.as_ref())
            .ok_or_else(|| DeliveryProblem::Integrity.error())?;
        explanation.candidates.push(DerivedIncidentQuery {
            causal_role: None,
            identity: Some(DerivedQueryIdentity::CachedStatement(native.context.clone())),
            sql: native.statement.payload.clone(),
            caller: None,
            evidence: vec![observation.as_ref().clone(), self.work.clone()],
        });
        Ok(explanation)
    }
}

fn qualified_inputs(native: &MssqlRetainedPlanDefinition, plan: &PortablePlan) -> BTreeSet<u32> {
    let Some(proof) = &native.relational_input_proof else { return BTreeSet::new() };
    plan.nodes()
        .into_iter()
        .filter_map(|node| {
            let input = node.facts().relational_input?;
            (input.qualified_kind() != RelationalInputKind::Unknown
                && proof.bindings.iter().any(|binding| binding.node_id == node.id && binding.input == input))
            .then_some(node.id)
        })
        .collect()
}

fn is_competing_relational_rule(rule: &PlanRuleId) -> bool {
    [
        MssqlPlanRule::ImplicitConversion.id(),
        PortablePlanRule::Spill.id(),
        MssqlPlanRule::MemoryGrant.id(),
        MssqlPlanRule::MemoryGrantFeedback.id(),
        PortablePlanRule::Misestimate.id(),
        PortablePlanRule::NestedLoops.id(),
    ]
    .contains(rule)
}

/// Only freshly derived insight messages may authorize retained wording.
fn explain_insights<Q>(
    explanation: &mut IncidentExplanation<Q>,
    all_items: &[PlanInsight],
    qualified_relational: &BTreeSet<u32>,
    parameter_mechanism: Option<&RetainedParameterMechanism>,
) -> Option<()> {
    let mut mechanisms = Vec::new();
    let mut actions = Vec::new();
    let mut verifies = Vec::new();
    if !qualified_relational.is_empty() {
        let involved = |item: &PlanInsight| item.nodes.iter().any(|id| qualified_relational.contains(id));
        let direct = all_items.iter().filter(|item| involved(item));
        let competing = all_items.iter().filter(|item| !involved(item) && is_competing_relational_rule(&item.rule));
        let mut details = vec![message!("view.relational_input_question.retained_context")];
        actions.push(message!("view.relational_input_question.action"));
        for item in direct.chain(competing) {
            details.push(item.detail.source()?.clone());
            if !item.fix.is_empty() {
                let fix = item.fix.source()?;
                if !actions.contains(fix) {
                    actions.push(fix.clone());
                }
            }
        }
        mechanisms.push(Message::paragraph(details));
        verifies.push(message!("view.relational_input_question.verify"));
    }
    if let Some(mechanism) = parameter_mechanism
        && let Some(context) = all_items.iter().find(|item| item.rule == PortablePlanRule::ParameterContext.id())
    {
        let (detail, action, verify) = parameter_wording(all_items, context, mechanism)?;
        mechanisms.push(detail);
        actions.push(action);
        verifies.push(verify);
    }
    explanation.mechanism = paragraphs(mechanisms);
    explanation.action = paragraphs(actions);
    explanation.verify = paragraphs(verifies);
    explanation.add_limitation(message!("view.relational_input_question.execution_limit"));
    Some(())
}

fn paragraphs(messages: Vec<Message>) -> Option<Message> {
    (!messages.is_empty()).then(|| Message::sequence(messages, "\n\n"))
}

fn parameter_wording(
    items: &[PlanInsight],
    context: &PlanInsight,
    mechanism: &RetainedParameterMechanism,
) -> Option<(Message, Message, Message)> {
    let mut detail = context.detail.source()?.clone();
    let mut action = context.fix.source()?.clone();
    let mut verify = context.verify.source()?.clone();
    let matching = |rule: PlanRuleId, nodes: &BTreeSet<u32>| {
        items.iter().find(|item| item.rule == rule && item.nodes.iter().any(|id| nodes.contains(id)))
    };
    match mechanism {
        RetainedParameterMechanism::CachedLookup { lookup_nodes } => {
            if let Some(lookup) = matching(MssqlPlanRule::KeyLookups.id(), lookup_nodes) {
                detail = Message::append_paragraph(detail, lookup.detail.source()?.clone());
                action = lookup.fix.source()?.clone();
                verify = lookup.verify.source()?.clone();
            }
        }
        RetainedParameterMechanism::UnderestimatedSeek { .. } => {
            action = Message::append_paragraph(action, message!("insight.parameter_context.access_fix"));
        }
        RetainedParameterMechanism::CachedSelectiveScan { scan_nodes } => {
            if let Some(scan) = matching(PortablePlanRule::ScanFilter.id(), scan_nodes) {
                detail = Message::append_paragraph(detail, scan.detail.source()?.clone());
                action = Message::append_paragraph(action, scan.fix.source()?.clone());
            }
        }
    }
    Some((detail, action, verify))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        Severity,
        plan::{InsightArea, PortablePlanRule},
    };

    #[test]
    fn only_a_recomputed_plan_can_supply_retained_recommendations() {
        let detail = message!("view.relational_input_question.retained_context");
        let fix = message!("insight.parameter_context.access_fix");
        let insight = PlanInsight {
            rule: PortablePlanRule::ScanFilter.id(),
            area: InsightArea::Index,
            severity: Severity::Medium,
            impact: 0.5,
            fixed_weight: false,
            nodes: vec![7],
            title: detail.clone().into(),
            detail: detail.into(),
            fix: fix.clone().into(),
            fix_sql: None,
            verify: message!("view.relational_input_question.verify").into(),
            index_hint: None,
            scan_context: None,
        };
        let matching = BTreeSet::from([7]);
        let insights = [insight.clone(), insight];
        let mut words = IncidentExplanation::<()>::default();
        explain_insights(&mut words, &insights, &matching, None).unwrap();
        assert!(words.mechanism.unwrap().is_catalog_message());
        assert_eq!(
            words.action,
            Some(Message::sequence(vec![message!("view.relational_input_question.action"), fix], "\n\n"))
        );
        let imported: Vec<PlanInsight> = serde_json::from_slice(&serde_json::to_vec(&insights).unwrap()).unwrap();
        assert_eq!(imported, insights);
        assert!(explain_insights(&mut IncidentExplanation::<()>::default(), &imported, &matching, None).is_none());
    }

    #[test]
    fn recognizes_competing_mssql_relational_plan_rules() {
        assert!(is_competing_relational_rule(&MssqlPlanRule::ImplicitConversion.id()));
        assert!(is_competing_relational_rule(&MssqlPlanRule::MemoryGrantFeedback.id()));
        assert!(!is_competing_relational_rule(&PortablePlanRule::ParameterContext.id()));
    }
}
