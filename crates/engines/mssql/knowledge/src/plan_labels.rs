//! Finding roles and labels for the engine's declared plan rules.
use culprit_check_kit::plan_rule_labels::{InsightRole, InsightRule};
use culprit_model::catalog_key;
use culprit_model::finding::FindingCause;
use culprit_mssql_portable::plan::MssqlPlanRule;

pub const PLAN_RULES: &[InsightRule] = &[
    InsightRule::new(MssqlPlanRule::KeyLookups.id(), catalog_key!("insight.key_lookups.rule"), InsightRole::KeyLookup),
    InsightRule::new(
        MssqlPlanRule::MissingIndexHint.id(),
        catalog_key!("insight.missing_index_hint.rule"),
        InsightRole::Cause(FindingCause::IndexRequest),
    ),
    InsightRule::new(
        MssqlPlanRule::ImplicitConversion.id(),
        catalog_key!("insight.implicit_conversion.rule"),
        InsightRole::Covered,
    ),
    InsightRule::new(MssqlPlanRule::ScalarUdf.id(), catalog_key!("insight.scalar_udf.rule"), InsightRole::Standalone),
    InsightRule::new(
        MssqlPlanRule::ParallelismBlocked.id(),
        catalog_key!("insight.parallelism_blocked.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(MssqlPlanRule::EagerSpool.id(), catalog_key!("insight.eager_spool.rule"), InsightRole::Standalone),
    InsightRule::new(
        MssqlPlanRule::MemoryGrant.id(),
        catalog_key!("insight.memory_grant.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(
        MssqlPlanRule::MemoryGrantFeedback.id(),
        catalog_key!("insight.memory_grant_feedback.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(
        MssqlPlanRule::RelationalInputAccess.id(),
        catalog_key!("insight.relational_input_access.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(
        MssqlPlanRule::ParameterContext.id(),
        catalog_key!("insight.parameter_context.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(
        MssqlPlanRule::MissingStatistics.id(),
        catalog_key!("insight.missing_statistics.rule"),
        InsightRole::Covered,
    ),
    InsightRule::new(
        MssqlPlanRule::OptimizerTimeout.id(),
        catalog_key!("insight.optimizer_timeout.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(MssqlPlanRule::LegacyCe.id(), catalog_key!("insight.legacy_ce.rule"), InsightRole::Standalone),
    InsightRule::new(
        MssqlPlanRule::ManyToMany.id(),
        catalog_key!("insight.many_to_many.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(
        MssqlPlanRule::RemoteQuery.id(),
        catalog_key!("insight.remote_query.rule"),
        InsightRole::Standalone,
    ),
];

pub const SHORT_PLAN_RULE_LABELS: &[culprit_check_kit::plan_rule_labels::RuleLabel] = &[
    (MssqlPlanRule::KeyLookups.id(), catalog_key!("view.dashboard.plans.rule.key_lookups")),
    (MssqlPlanRule::MissingIndexHint.id(), catalog_key!("view.dashboard.plans.rule.missing_index_hint")),
    (MssqlPlanRule::ImplicitConversion.id(), catalog_key!("view.dashboard.plans.rule.implicit_conversion")),
    (MssqlPlanRule::ScalarUdf.id(), catalog_key!("view.dashboard.plans.rule.scalar_udf")),
    (MssqlPlanRule::ParallelismBlocked.id(), catalog_key!("view.dashboard.plans.rule.parallelism_blocked")),
    (MssqlPlanRule::EagerSpool.id(), catalog_key!("view.dashboard.plans.rule.eager_spool")),
    (MssqlPlanRule::MemoryGrant.id(), catalog_key!("view.dashboard.plans.rule.memory_grant")),
    (MssqlPlanRule::MissingStatistics.id(), catalog_key!("view.dashboard.plans.rule.missing_statistics")),
    (MssqlPlanRule::OptimizerTimeout.id(), catalog_key!("view.dashboard.plans.rule.optimizer_timeout")),
    (MssqlPlanRule::LegacyCe.id(), catalog_key!("view.dashboard.plans.rule.legacy_ce")),
    (MssqlPlanRule::ManyToMany.id(), catalog_key!("view.dashboard.plans.rule.many_to_many")),
    (MssqlPlanRule::RemoteQuery.id(), catalog_key!("view.dashboard.plans.rule.remote_query")),
];
