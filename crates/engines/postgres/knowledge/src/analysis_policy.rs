//! PostgreSQL plan, statement, and evidence analysis policies.

use culprit_check_kit::OptInCheck;
use culprit_check_kit::engine_policy::{EngineAnalysisPolicy, PlanAnalysisPolicy};
use culprit_check_kit::evidence::requirements::EvidencePolicy;
use culprit_postgres_portable as portable;

pub static PLAN_ANALYSIS_POLICY: PlanAnalysisPolicy = PlanAnalysisPolicy {
    insight_rules: crate::plan_labels::PLAN_RULES,
    hypertable_chunk_table_kind: Some(portable::CHUNK_TABLE_KIND),
    preserved_table_kinds: portable::PRESERVED_TABLE_KINDS,
    ..PlanAnalysisPolicy::DEFAULT
};

pub static ANALYSIS_POLICY: EngineAnalysisPolicy = EngineAnalysisPolicy {
    id: &portable::ID,
    opt_in_checks: &[
        OptInCheck::AuditDisabled,
        OptInCheck::BackupRetentionShort,
        OptInCheck::BigResult,
        OptInCheck::ChattyQuery,
        OptInCheck::Config,
        OptInCheck::ConnectionChurn,
        OptInCheck::Deadlocks,
        OptInCheck::DuplicateIndex,
        OptInCheck::FilteredScan,
        OptInCheck::HeldCleanup,
        OptInCheck::IntegrityCheckOverdue,
        OptInCheck::LargeRows,
        OptInCheck::LogVolume,
        OptInCheck::OperationalErrors,
        OptInCheck::OverIndexed,
        OptInCheck::OverlappingIndex,
        OptInCheck::PasswordAuthEnabled,
        OptInCheck::PlanInsights,
        OptInCheck::PlanWarnings,
        OptInCheck::PlanningTime,
        OptInCheck::PublicEndpoint,
        OptInCheck::Regression,
        OptInCheck::RepeatedRequest,
        OptInCheck::ReplicaLag,
        OptInCheck::ScanHeavy,
        OptInCheck::SequenceCapacity,
        OptInCheck::StaleStatistics,
        OptInCheck::UnencryptedConnections,
        OptInCheck::UnindexedForeignKey,
        OptInCheck::UnusedIndex,
        OptInCheck::WorkerPressure,
    ],
    connection_churn: Some(&crate::connection_churn::RULE),
    statements: crate::settings::STATEMENT_POLICY,
    large_value_advice: Some(&crate::json_columns::ADVICE),
    assess_statistics: crate::stale_statistics::assess,
    foreign_key_words: crate::index_advice::FOREIGN_KEYS,
    new_index_cost: None,
    modify_existing_index: crate::index_advice::modify_existing_index,
    plan: &PLAN_ANALYSIS_POLICY,
    brief_rules: &portable::BRIEF_RULES,
    non_config_settings: crate::settings::NON_CONFIG_SETTINGS,
    short_plan_rule_labels: crate::family::plan_labels::SHORT_PLAN_RULE_LABELS,
    connection_detail_signals: &[
        culprit_model::resources::signal_id::SESSION_LENGTH,
        culprit_model::resources::signal_id::SESSIONS_ABANDONED,
    ],
    omit_large_included_columns: None,
    dead_explains_bloat: Some(crate::table_bloat::DEAD_EXPLAINS_BLOAT),
};

pub const EVIDENCE_POLICY: EvidencePolicy = EvidencePolicy {
    settings_sources: &[crate::scan_sources::ADVICE_SETTINGS.name],
    operational_sources: crate::scan_sources::OPERATIONAL_COUNTER_SOURCES,
    per_node_index_usage_source: None,
    counts_cancelled_runs: false,
};
