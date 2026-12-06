//! Plan step selection and step cost-share helpers shared by the agent brief, plan viewer, CLI tree, and exports.

use culprit_model::finding::{Finding, QueryRef};
use culprit_model::plan::{PlanNode, PortablePlan};
use culprit_plans::insights::PlanInput;

use crate::refine::PortableFacts;

/// Select the plan step highlighted for a finding: the explicitly referenced node when present, otherwise the
/// costed working step when the finding focuses the plan view.
pub fn finding_step_with<'a, Facts: PortableFacts>(
    finding: &Finding<Facts>,
    r: &QueryRef,
    input: PlanInput<'a>,
) -> Option<&'a PlanNode> {
    select_step(finding, r, input.wire(), || {
        culprit_plans::insights::working_step_in(input).filter(|n| input.step_share(n).is_some())
    })
}

fn select_step<'a, Facts: PortableFacts>(
    finding: &Finding<Facts>,
    r: &QueryRef,
    plan: &'a PortablePlan,
    working_step: impl FnOnce() -> Option<&'a PlanNode>,
) -> Option<&'a PlanNode> {
    if let Some(named) = r.plan_node.and_then(|id| plan.nodes().into_iter().find(|n| n.id == id)) {
        return Some(named);
    }
    if !finding.facts.portable().focuses_plan_view {
        return None;
    }
    working_step()
}

/// Cost share for one node in a portable plan.
pub fn finding_step_share(input: PlanInput<'_>, node: &PlanNode) -> Option<f64> {
    input.step_share(node)
}
