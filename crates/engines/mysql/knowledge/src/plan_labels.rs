//! Finding roles and labels for the engine's declared plan rules.
use culprit_check_kit::plan_rule_labels::{InsightRole, InsightRule};
use culprit_model::catalog_key;
use culprit_model::finding::FindingCause;
use culprit_mysql_portable::plan::MysqlPlanRule;

pub const PLAN_RULES: &[InsightRule] = &[
    InsightRule::new(MysqlPlanRule::JoinBuffer.id(), catalog_key!("insight.join_buffer.rule"), InsightRole::Standalone),
    InsightRule::new(
        MysqlPlanRule::TemporarySort.id(),
        catalog_key!("insight.temp_table_sort.rule"),
        InsightRole::Cause(FindingCause::Sort),
    ),
    InsightRule::new(
        MysqlPlanRule::IndexIgnored.id(),
        catalog_key!("insight.index_ignored.rule"),
        InsightRole::Standalone,
    ),
];

pub const SHORT_PLAN_RULE_LABELS: &[culprit_check_kit::plan_rule_labels::RuleLabel] = &[
    (MysqlPlanRule::JoinBuffer.id(), catalog_key!("view.dashboard.plans.rule.join_buffer")),
    (MysqlPlanRule::TemporarySort.id(), catalog_key!("view.dashboard.plans.rule.temp_table_sort")),
    (MysqlPlanRule::IndexIgnored.id(), catalog_key!("view.dashboard.plans.rule.index_ignored")),
];
