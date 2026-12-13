//! Finding roles and labels for the engine's declared plan rules.
use culprit_check_kit::plan_rule_labels::{InsightRole, InsightRule};
use culprit_model::catalog_key;
use culprit_postgres_portable::plan::PostgresPlanRule;

pub const PLAN_RULES: &[InsightRule] = &[
    InsightRule::new(
        PostgresPlanRule::PartitionFiltering.id(),
        catalog_key!("insight.partition_filtering.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(
        PostgresPlanRule::HeapFetches.id(),
        catalog_key!("insight.heap_fetches.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(
        PostgresPlanRule::LossyBitmap.id(),
        catalog_key!("insight.lossy_bitmap.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(
        PostgresPlanRule::WorkersShort.id(),
        catalog_key!("insight.workers_short.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(PostgresPlanRule::Jit.id(), catalog_key!("insight.jit.rule"), InsightRole::TimedRoot),
];
