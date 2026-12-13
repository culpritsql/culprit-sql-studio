//! Finding roles and labels for the engine's declared plan rules.
use culprit_check_kit::plan_rule_labels::{InsightRole, InsightRule};
use culprit_model::catalog_key;
use culprit_model::finding::FindingCause;
use culprit_sqlite_portable::plan::SqlitePlanRule;

pub const PLAN_RULES: &[InsightRule] = &[InsightRule::new(
    SqlitePlanRule::AutomaticIndex.id(),
    catalog_key!("insight.automatic_index.rule"),
    InsightRole::Cause(FindingCause::AutomaticIndex),
)];
