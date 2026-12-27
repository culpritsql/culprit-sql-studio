use super::*;
use culprit_model::i18n::recipe;
use culprit_model::plan_facts::{PlanMemoryGrantFeedback, PlanMemoryGrantFeedbackState};
use culprit_model::{
    PortablePlanRule,
    i18n::{Message, MessageValue},
    message,
};

const MIN_OVERSIZED_GRANT_KIB: f64 = 10.0 * 1024.0;
const MAX_USED_GRANT_FRACTION: f64 = 0.25;
const LARGE_GRANT_KIB: f64 = 1024.0 * 1024.0;
const MIN_GRANT_WAIT_MS: f64 = 100.0;

pub(super) fn memory_grant_feedback(cx: &Cx) -> Vec<Draft> {
    let Some(feedback) = disabled_feedback(cx.plan) else {
        return Vec::new();
    };
    let mut concern =
        Draft::new(MssqlPlanRule::MemoryGrantFeedback.id(), InsightArea::Memory, 0.0, vec![cx.plan.root.id]);
    concern.fixed_weight = true;
    concern.cap = Severity::Low;
    concern.title = recipe(|| t!("insight.memory_grant_feedback.title"));
    let mut detail = vec![message!("insight.memory_grant_feedback.detail")];
    detail.extend(feedback.previous_grant_kb.as_ref().map(|kilobytes| {
        message!("insight.memory_grant_feedback.previous_grant", kilobytes = MessageValue::Digits(kilobytes.clone()))
    }));
    detail.push(message!("insight.memory_grant_feedback.limit"));
    concern.detail = Message::paragraph(detail);
    concern.fix = message!("insight.memory_grant_feedback.fix");
    concern.verify = message!("insight.memory_grant_feedback.verify");
    vec![concern]
}

/// SQL Server's own verdict that it gave up adjusting the grant of this plan. It counts only if the plan ran: a saved
/// property, a version, or counters of another statement in the batch don't show that.
pub(in crate::plan) fn disabled_feedback(plan: &PortablePlan) -> Option<&PlanMemoryGrantFeedback> {
    let feedback = plan.facts().memory_grant_feedback.as_ref()?;
    (plan.kind == PlanKind::Actual
        && feedback.is_valid()
        && feedback.runtime_observed
        && feedback.state == PlanMemoryGrantFeedbackState::DisabledUnstable
        && plan.nodes().iter().any(|node| node.has_run()))
    .then_some(feedback)
}

/// The pages that an exchange wrote to tempdb don't come from a memory grant, so the shared rule about spills doesn't explain
/// them.
pub(super) fn exchange_spill(cx: &Cx) -> Vec<Draft> {
    cx.nodes
        .iter()
        .filter(|node| node.facts().exchange_spill == Some(true))
        .map(|node| {
            let mut concern =
                Draft::new(PortablePlanRule::Spill.id(), InsightArea::Parallelism, cx.share(node), vec![node.id]);
            concern.title = match culprit_model::plan::spill_pages(node) {
                Some(pages) => {
                    let size = format::bytes(pages * 8192.0);
                    recipe(|| t!("insight.spill.exchange.title_size", op = &node.op, size = &size))
                }
                None => recipe(|| t!("insight.spill.exchange.title", op = &node.op)),
            };
            concern.detail = message!("insight.spill.exchange.detail");
            concern.fix = message!("insight.spill.exchange.fix");
            concern.verify = message!("insight.spill.exchange.verify");
            concern
        })
        .collect()
}

pub(super) fn memory_grant(cx: &Cx) -> Vec<Draft> {
    let facts = cx.plan.facts();
    let mut out = Vec::new();
    let root = cx.plan.root.id;
    let measured_memory = |value: f64| value.is_finite() && value >= 0.0;
    if let (Some(granted), Some(used)) = (
        facts.memory_granted_kb.filter(|value| measured_memory(*value)),
        facts.memory_max_used_kb.filter(|value| measured_memory(*value)),
    ) && has_actuals(cx.plan)
        && granted >= MIN_OVERSIZED_GRANT_KIB
        && used < MAX_USED_GRANT_FRACTION * granted
    {
        out.push(oversized_grant(cx, granted, used));
    } else if let Some(desired) = facts.memory_desired_kb.filter(|value| measured_memory(*value))
        && !has_actuals(cx.plan)
        && desired >= LARGE_GRANT_KIB
    {
        let mut d = Draft::new(
            MssqlPlanRule::MemoryGrant.id(),
            InsightArea::Memory,
            0.1,
            vec![memory_node(cx).unwrap_or(root)],
        );
        d.fixed_weight = true;
        // A large compiled desire is plan context; actual reservation and pressure remain unproved.
        d.cap = Severity::Low;
        d.subtree = true;
        d.title = recipe(|| t!("insight.memory_grant.desired.title", size = format::bytes(desired * 1024.0)));
        d.detail = message!("insight.memory_grant.desired.detail");
        d.fix = message!("insight.memory_grant.desired.fix");
        d.verify = message!("insight.memory_grant.desired.verify");
        out.push(d);
    }
    if let Some(wait) = facts.memory_grant_wait_ms.filter(|w| w.is_finite() && *w >= MIN_GRANT_WAIT_MS) {
        let mut d = Draft::new(MssqlPlanRule::MemoryGrant.id(), InsightArea::Memory, 0.2, vec![root]);
        d.fixed_weight = true;
        d.cost_ms = Some(wait);
        d.floor = Severity::Medium;
        d.title = recipe(|| t!("insight.memory_grant.wait.title", time = format::duration(wait)));
        d.detail = message!("insight.memory_grant.wait.detail");
        d.fix = message!("insight.memory_grant.wait.fix");
        d.verify = message!("insight.memory_grant.wait.verify");
        out.push(d);
    }
    out
}

fn oversized_grant(cx: &Cx, granted: f64, used: f64) -> Draft {
    let mut draft = Draft::new(
        MssqlPlanRule::MemoryGrant.id(),
        InsightArea::Memory,
        0.15,
        vec![memory_node(cx).unwrap_or(cx.plan.root.id)],
    );
    draft.fixed_weight = true;
    draft.subtree = true;
    draft.floor = if granted >= LARGE_GRANT_KIB { Severity::High } else { Severity::Medium };
    draft.title = recipe(|| {
        t!(
            "insight.memory_grant.oversized.title",
            granted = format::bytes(granted * 1024.0),
            used = format::bytes(used * 1024.0)
        )
    });
    let mut detail = vec![message!("insight.memory_grant.oversized.detail")];
    detail.extend(
        cx.plan
            .facts()
            .memory_grant_warning
            .as_ref()
            .map(|warning| message!("insight.memory_grant.oversized.warned", warning = MessageValue::name(warning))),
    );
    draft.fix = message!("insight.memory_grant.oversized.fix");
    draft.verify = message!("insight.memory_grant.oversized.verify");
    if let Some(input) = parameters::oversized_grant_input(cx) {
        detail.push(input.detail(cx.policy.grammar()));
        if !draft.nodes.contains(&input.node.id) {
            draft.nodes.push(input.node.id);
        }
        draft.fix = message!("insight.memory_grant.tvp.investigate");
        draft.verify = message!("insight.memory_grant.tvp.verify");
    }
    draft.detail = Message::paragraph(detail);
    draft
}

pub(super) fn memory_node(cx: &Cx) -> Option<u32> {
    cx.nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Sort || n.op.contains("Hash"))
        .max_by(|a, b| a.self_cost.total_cmp(&b.self_cost))
        .map(|n| n.id)
}
