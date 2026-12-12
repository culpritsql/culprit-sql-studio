//! Short labels for the native plan rules shown on the dashboard.

pub const SHORT_PLAN_RULE_LABELS: &[culprit_check_kit::plan_rule_labels::RuleLabel] = &[
    (
        culprit_model::plan::PlanRuleId::from_static("heap-fetches"),
        culprit_model::catalog_key!("view.dashboard.plans.rule.heap_fetches"),
    ),
    (
        culprit_model::plan::PlanRuleId::from_static("lossy-bitmap"),
        culprit_model::catalog_key!("view.dashboard.plans.rule.lossy_bitmap"),
    ),
    (
        culprit_model::plan::PlanRuleId::from_static("workers-short"),
        culprit_model::catalog_key!("view.dashboard.plans.rule.workers_short"),
    ),
    (culprit_model::plan::PlanRuleId::from_static("jit"), culprit_model::catalog_key!("view.dashboard.plans.rule.jit")),
];
