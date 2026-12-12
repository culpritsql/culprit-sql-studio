//! Short labels for the native plan rules shown on the dashboard.

pub const SHORT_PLAN_RULE_LABELS: &[culprit_check_kit::plan_rule_labels::RuleLabel] = &[
    (
        culprit_model::plan::PlanRuleId::from_static("join-buffer"),
        culprit_model::catalog_key!("view.dashboard.plans.rule.join_buffer"),
    ),
    (
        culprit_model::plan::PlanRuleId::from_static("temp-table-sort"),
        culprit_model::catalog_key!("view.dashboard.plans.rule.temp_table_sort"),
    ),
    (
        culprit_model::plan::PlanRuleId::from_static("index-ignored"),
        culprit_model::catalog_key!("view.dashboard.plans.rule.index_ignored"),
    ),
];
