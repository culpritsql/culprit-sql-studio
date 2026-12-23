//! SQL Server plan, statement, and evidence analysis policies.

use culprit_check_kit::OptInCheck;
use culprit_check_kit::engine_policy::{
    EngineAnalysisPolicy, ForeignKeyWords, PlanAnalysisPolicy, StatisticsMaintenance,
};
use culprit_check_kit::evidence::requirements::EvidencePolicy;
use culprit_mssql_portable as portable;

pub static PLAN_ANALYSIS_POLICY: PlanAnalysisPolicy = PlanAnalysisPolicy {
    insight_rules: crate::plan_labels::PLAN_RULES,
    advice_downgrade_rules: portable::plan::ADVICE_DOWNGRADE_RULES,
    synthetic_column_prefixes: portable::plan::SYNTHETIC_COLUMN_PREFIXES,
    statistics_maintenance: |statement| {
        portable::mssql_statistics_target(statement)
            .map(|target| StatisticsMaintenance { operation: portable::plan::STATISTICS_MAINTENANCE_OPERATION, target })
    },
    complete_plan: crate::plan_catalog::complete,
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
        OptInCheck::FailingQuery,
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
        OptInCheck::SequenceCapacity,
        OptInCheck::StaleStatistics,
        OptInCheck::UnencryptedConnections,
        OptInCheck::UnindexedForeignKey,
        OptInCheck::UnusedIndex,
        OptInCheck::WorkerPressure,
    ],
    connection_churn: Some(&crate::connection_churn::RULE),
    statements: crate::error_capture::STATEMENT_POLICY,
    large_value_advice: None,
    assess_statistics: crate::stale_statistics::assess,
    foreign_key_words: ForeignKeyWords::NONE,
    new_index_cost: None,
    modify_existing_index: crate::index_widening::modify_existing_index,
    plan: &PLAN_ANALYSIS_POLICY,
    brief_rules: &portable::BRIEF_RULES,
    non_config_settings: &[crate::query_store::settings::SIZE_MB],
    short_plan_rule_labels: crate::plan_labels::SHORT_PLAN_RULE_LABELS,
    connection_detail_signals: &[
        culprit_model::resources::signal_id::SESSION_LENGTH,
        culprit_model::resources::signal_id::POOLED_REUSE,
        culprit_model::resources::signal_id::SESSIONS_ABANDONED,
    ],
    omit_large_included_columns: Some(crate::included_columns::omit_large_message),
    dead_explains_bloat: None,
};

pub const EVIDENCE_POLICY: EvidencePolicy = EvidencePolicy {
    settings_sources: &[
        crate::read_sources::resources::PERFORMANCE_COUNTERS.id,
        crate::read_sources::query_store::PLAN_CACHE_USE.id,
        crate::read_sources::resources::RESOURCE_USE.id,
    ],
    operational_sources: &[],
    per_node_index_usage_source: None,
    counts_cancelled_runs: true,
};
