//! Plan step selection and step cost-share explanations shared by the agent brief, plan viewer (`Plan.view`), CLI tree,
//! and exports.

use super::{Finding, PlanNode, QueryRef};
use culprit_portable_roster::BuiltinPlan as Plan;

pub fn finding_step_in<'a>(
    finding: &Finding,
    r: &QueryRef,
    view: crate::engines::PlanView<'a>,
) -> Option<&'a PlanNode> {
    finding_step_with(finding, r, crate::analysis::plan_presentation::PlanInput::from_view(view))
}

pub(super) fn finding_step_with<'a>(
    finding: &Finding,
    r: &QueryRef,
    input: crate::analysis::plan_presentation::PlanInput<'a>,
) -> Option<&'a PlanNode> {
    select_step(finding, r, input.wire(), || {
        culprit_plans::insights::working_step_in(input.portable()).filter(|n| input.step_share(n).is_some())
    })
}

fn select_step<'a>(
    finding: &Finding,
    r: &QueryRef,
    plan: &'a Plan,
    working_step: impl FnOnce() -> Option<&'a PlanNode>,
) -> Option<&'a PlanNode> {
    if let Some(named) = r.plan_node.and_then(|id| plan.nodes().into_iter().find(|n| n.id == id)) {
        return Some(named);
    }
    if !finding.facts.focuses_plan_view {
        return None;
    }
    working_step()
}

pub fn finding_step_share_in(view: crate::engines::PlanView<'_>, node: &PlanNode) -> Option<f64> {
    crate::analysis::plan_presentation::PlanInput::from_view(view).step_share(node)
}
