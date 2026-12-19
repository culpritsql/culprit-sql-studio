//! Portable inputs keep an admitted plan, its policy and its purpose together through presentation.
use std::borrow::Cow;

use culprit_model::plan::{
    AdmittedPlan, NativePlanFacts, NodeKind, PlanKind, PlanNode, PlanPurpose, PortablePlan as Plan,
};
use culprit_model::sql::{redact_sql_for_grammar, statement_body_for_grammar};
use culprit_model::{
    DateCastIndexUse, EngineId, EngineRefusal, ParallelWorkerRows, PlanCoverageWording, PlanPolicy, ResolveResult,
};

/// The portable plan and the policy supplied by its admitted owner.
#[derive(Clone, Copy)]
pub struct PlanInput<'a> {
    plan: &'a Plan,
    policy: PlanPolicy,
    purpose: PlanPurpose,
}

impl<'a, F: NativePlanFacts> From<AdmittedPlan<'a, F>> for PlanInput<'a> {
    fn from(view: AdmittedPlan<'a, F>) -> Self {
        Self::admitted(view.wire().portable(), view.policy())
    }
}

impl<'a> PlanInput<'a> {
    /// Bind an already portable tree. For wire data, use `PlanScope::open` or an `AdmittedPlan`.
    pub fn for_policy(plan: &'a Plan, policy: PlanPolicy) -> ResolveResult<Self> {
        if &plan.engine != policy.id {
            return Err(EngineRefusal::InvalidSource);
        }
        Ok(Self::admitted(plan, policy))
    }

    fn admitted(plan: &'a Plan, policy: PlanPolicy) -> Self {
        Self { plan, policy, purpose: plan_purpose(plan, policy) }
    }

    pub fn purpose(self) -> PlanPurpose {
        self.purpose
    }

    /// Saved plans derive purpose again from the masked text. An opaque parameter header
    /// can hide either a DDL verb or the owner's internal index build.
    pub(crate) fn redacted_statement(self) -> Option<String> {
        let source = self.plan.statement.as_deref()?;
        let grammar = self.grammar();
        let redacted = redact_sql_for_grammar(source, grammar);
        if self.purpose != PlanPurpose::SchemaChange {
            return Some(redacted);
        }
        let body = statement_body_for_grammar(source, grammar);
        if let Some(verb) = schema_verb(body) {
            if schema_verb(statement_body_for_grammar(&redacted, grammar)) != Some(verb) {
                return Some(format!("{verb} …"));
            }
        } else if body.len() < source.len() {
            // An internal build has no DDL verb. Only remove the prefix if the full redactor
            // already published every byte of the independently masked body.
            let masked_body = redact_sql_for_grammar(body, grammar);
            if redacted.ends_with(&masked_body) {
                return Some(masked_body);
            }
        }
        Some(redacted)
    }

    pub(crate) fn presentation(self, redact: bool) -> PlanPresentation<'a> {
        let wire = if redact { Cow::Owned(crate::redact::portable(self)) } else { Cow::Borrowed(self.plan) };
        PlanPresentation { source: self, wire }
    }

    pub(crate) fn estimated(self) -> PlanPresentation<'a> {
        let mut estimated = self.plan.clone();
        estimated.kind = PlanKind::Estimated;
        estimated.view = None;
        PlanPresentation { source: self, wire: Cow::Owned(estimated) }
    }

    pub fn wire(self) -> &'a Plan {
        self.plan
    }

    pub fn id(self) -> EngineId {
        self.plan.engine.clone()
    }

    pub fn policy(self) -> PlanPolicy {
        self.policy
    }

    pub(crate) fn dialect(self) -> &'static dyn culprit_model::dialect::Dialect {
        self.policy().dialect()
    }

    pub fn estimated_work_threshold(self) -> Option<f64> {
        self.policy().plan_work_threshold(self.wire().cost_input())
    }

    pub fn grammar(self) -> &'static culprit_model::dialect::GrammarProfile {
        self.policy().grammar()
    }

    pub fn does_real_work(self) -> bool {
        culprit_model::plan::does_real_work_for(self.wire(), || self.estimated_work_threshold())
    }

    pub fn uncosted_steps(self) -> Vec<&'a PlanNode> {
        self.wire().uncosted_steps_for(|| self.policy().has_uncosted_plan_sort_and_temp_steps())
    }

    pub fn states_shares(self) -> bool {
        self.wire().weighed() && self.does_real_work() && self.uncosted_steps().is_empty()
    }

    pub fn step_share(self, node: &PlanNode) -> Option<f64> {
        let plan = self.wire();
        (self.states_shares() && node.self_cost > 0.0 && plan.guess(node).is_none()).then(|| plan.cost_share(node))
    }

    pub fn is_system_object(self, object: &str) -> bool {
        self.policy().is_system_object(object)
    }

    pub(super) fn nested_loop_inference(self) -> bool {
        self.policy().nested_loop_conditions_support_cross_join_inference()
    }

    pub(super) fn infer_unqualified_catalog_objects(self) -> bool {
        self.policy().infer_unqualified_catalog_objects()
    }

    pub(super) fn date_cast_index_use(self) -> DateCastIndexUse {
        self.policy().date_cast_index_use()
    }

    pub(super) fn coverage_wording(self) -> PlanCoverageWording {
        self.policy().coverage_wording()
    }

    pub(super) fn parallel_worker_rows(self) -> Option<ParallelWorkerRows> {
        self.policy().parallel_worker_rows()
    }
}

/// A presentation can only be derived from its source. Redacting SQL must not change its purpose.
pub(crate) struct PlanPresentation<'a> {
    source: PlanInput<'a>,
    wire: Cow<'a, Plan>,
}

impl<'a> PlanPresentation<'a> {
    pub(crate) fn input(&self) -> PlanInput<'_> {
        PlanInput { plan: &self.wire, ..self.source }
    }

    pub(crate) fn into_wire(self) -> Cow<'a, Plan> {
        self.wire
    }
}

/// A schema operation can legitimately scan and sort a whole table. The owner recognizes
/// internal build statements whose spelling is specific to its plan format.
fn plan_purpose(plan: &Plan, policy: PlanPolicy) -> PlanPurpose {
    if super::catalog::updates_statistics(plan) {
        return PlanPurpose::StatisticsMaintenance;
    }
    let statement = statement_body_for_grammar(plan.statement.as_deref().unwrap_or_default(), policy.grammar());
    if schema_verb(statement).is_some()
        || (plan.root.kind == NodeKind::Modify
            && policy.dialect().plan_expressions().is_some_and(|owner| owner.is_internal_index_build(statement)))
    {
        PlanPurpose::SchemaChange
    } else {
        PlanPurpose::Statement
    }
}

fn schema_verb(statement: &str) -> Option<&'static str> {
    const VERBS: &[&str] = &["CREATE", "ALTER", "DROP", "TRUNCATE", "REINDEX", "CLUSTER", "VACUUM", "ANALYZE"];
    let first = statement.split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '$')).next()?;
    VERBS.iter().copied().find(|verb| first.eq_ignore_ascii_case(verb))
}
