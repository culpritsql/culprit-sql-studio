//! YugabyteDB plan, statement, and evidence analysis policies.

use culprit_check_kit::SharedCheck;
use culprit_check_kit::engine_policy::{EngineAnalysisPolicy, ForeignKeyWords, PlanAnalysisPolicy};
use culprit_check_kit::query_health::StatementPolicy;
use culprit_yugabyte_portable as portable;

pub use crate::evidence_rules::POLICY as EVIDENCE_POLICY;

pub static PLAN_ANALYSIS_POLICY: PlanAnalysisPolicy = PlanAnalysisPolicy::DEFAULT;

pub static ANALYSIS_POLICY: EngineAnalysisPolicy = EngineAnalysisPolicy {
    id: &portable::ID,
    // Statement statistics omit network wait times. YSQL exposes no measured disk latency.
    opt_in_checks: &[
        SharedCheck::BackupRetentionShort,
        SharedCheck::BigResult,
        SharedCheck::ChattyQuery,
        SharedCheck::DuplicateIndex,
        SharedCheck::FilteredScan,
        SharedCheck::OverlappingIndex,
        SharedCheck::PlanInsights,
        SharedCheck::PlanWarnings,
        SharedCheck::PublicEndpoint,
        SharedCheck::Regression,
        SharedCheck::RepeatedRequest,
        SharedCheck::SampledShare,
        SharedCheck::UnencryptedConnections,
        SharedCheck::UnindexedForeignKey,
        SharedCheck::UnusedIndex,
    ],
    connection_churn: None,
    statements: StatementPolicy { family: crate::family::statement_family::POLICY, ..StatementPolicy::EMPTY },
    recorded_statements: Some(&crate::recorded_statement::QueryIds),
    large_value_advice: None,
    large_value_storage: Some(culprit_model::catalog_key!("check.large_rows.storage.yugabyte")),
    audit_log: None,
    assess_statistics: |_| Default::default(),
    foreign_key_words: ForeignKeyWords::NONE,
    new_index_cost: |table_kind| Some(crate::index_advice::new_index_cost(table_kind)),
    turn_on_page_checksums: None,
    modify_existing_index: crate::index_advice::modify_existing_index,
    plan: &PLAN_ANALYSIS_POLICY,
    brief_rules: &portable::BRIEF_RULES,
    non_config_settings: &[],
    short_plan_rule_labels: crate::family::plan_labels::SHORT_PLAN_RULE_LABELS,
    connection_detail_signals: &[
        culprit_model::resources::signal_id::SESSION_LENGTH,
        culprit_model::resources::signal_id::SESSIONS_ABANDONED,
    ],
    omit_large_included_columns: None,
    dead_explains_bloat: None,
};
