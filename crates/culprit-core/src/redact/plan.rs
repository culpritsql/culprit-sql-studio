//! Plan tree, `PlanFacts`, `PlanNodeFacts`, and native plan format redaction over `culprit_plans::redact`.

use crate::engines::PlanView;
use culprit_portable_roster::BuiltinPlan as Plan;

pub fn redact_plan_in(view: PlanView<'_>) -> Plan {
    let policy = view.policy();
    let portable = culprit_plans::redact::redact_portable_plan(view.wire().portable(), policy);
    let mut redacted =
        Plan::from_parts(portable, view.wire().native().cloned()).expect("redaction preserves the plan owner and tree");
    redacted.redact_native(&policy).expect("admitted native plan redaction preserves its owner");
    redacted
}
