//! SQLite plan, statement, and evidence analysis policies.

use culprit_check_kit::SharedCheck;
use culprit_check_kit::engine_policy::{EngineAnalysisPolicy, PlanAnalysisPolicy};
use culprit_check_kit::evidence::requirements::EvidencePolicy;
use culprit_check_kit::query_health::StatementPolicy;
use culprit_sqlite_portable as portable;

pub static PLAN_ANALYSIS_POLICY: PlanAnalysisPolicy =
    PlanAnalysisPolicy { insight_rules: crate::plan_labels::PLAN_RULES, ..PlanAnalysisPolicy::DEFAULT };

pub static ANALYSIS_POLICY: EngineAnalysisPolicy = EngineAnalysisPolicy {
    id: &portable::ID,
    // The application log lacks network wait time and storage latency.
    opt_in_checks: &[
        SharedCheck::Config,
        SharedCheck::DuplicateIndex,
        SharedCheck::PlanInsights,
        SharedCheck::RepeatedRequest,
        SharedCheck::UnindexedForeignKey,
    ],
    connection_churn: None,
    statements: StatementPolicy::EMPTY,
    recorded_statements: None,
    large_value_advice: None,
    large_value_storage: None,
    audit_log: None,
    assess_statistics: |_| Default::default(),
    foreign_key_words: crate::foreign_key_words::FOREIGN_KEYS,
    new_index_cost: |_| None,
    turn_on_page_checksums: None,
    modify_existing_index: crate::guidance::modify_existing_index,
    plan: &PLAN_ANALYSIS_POLICY,
    brief_rules: &portable::BRIEF_RULES,
    non_config_settings: &[],
    short_plan_rule_labels: &[],
    connection_detail_signals: &[],
    omit_large_included_columns: None,
    dead_explains_bloat: None,
};

pub const EVIDENCE_POLICY: EvidencePolicy = EvidencePolicy {
    declared: crate::reads::SOURCES,
    settings_sources: &[],
    operational_sources: &[],
    room_for_requests: None,
    per_node_index_usage_source: None,
    counts_cancelled_runs: false,
    plan_cache_source: None,
};
