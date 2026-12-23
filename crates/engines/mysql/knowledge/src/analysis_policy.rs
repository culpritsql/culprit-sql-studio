//! MySQL and MariaDB plan, statement, and evidence analysis policies.

use culprit_check_kit::OptInCheck;
use culprit_check_kit::engine_policy::{EngineAnalysisPolicy, ForeignKeyWords, PlanAnalysisPolicy};
use culprit_check_kit::evidence::requirements::EvidencePolicy;

pub static PLAN_ANALYSIS_POLICY: PlanAnalysisPolicy = PlanAnalysisPolicy {
    insight_rules: crate::plan_labels::PLAN_RULES,
    complete_plan: crate::plan_catalog::complete,
    ..PlanAnalysisPolicy::DEFAULT
};

pub static ANALYSIS_POLICY: EngineAnalysisPolicy = EngineAnalysisPolicy {
    id: &culprit_mysql_portable::ID,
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
        OptInCheck::OperationalErrors,
        OptInCheck::OverIndexed,
        OptInCheck::OverlappingIndex,
        OptInCheck::PasswordAuthEnabled,
        OptInCheck::PlanInsights,
        OptInCheck::PlanWarnings,
        OptInCheck::PublicEndpoint,
        OptInCheck::Regression,
        OptInCheck::RepeatedRequest,
        OptInCheck::ReplicaLag,
        OptInCheck::ScanHeavy,
        OptInCheck::SequenceCapacity,
        OptInCheck::UnencryptedConnections,
        OptInCheck::UnindexedForeignKey,
        OptInCheck::UnusedIndex,
        OptInCheck::WorkerPressure,
    ],
    connection_churn: Some(&crate::connection_churn::RULE),
    statements: crate::failure_advice::STATEMENT_POLICY,
    large_value_advice: None,
    assess_statistics: |_| Default::default(),
    foreign_key_words: ForeignKeyWords::NONE,
    new_index_cost: None,
    modify_existing_index: crate::index_advice::modify_existing_index,
    plan: &PLAN_ANALYSIS_POLICY,
    brief_rules: &culprit_mysql_portable::BRIEF_RULES,
    non_config_settings: crate::settings::NON_CONFIG_SETTINGS,
    short_plan_rule_labels: crate::plan_labels::SHORT_PLAN_RULE_LABELS,
    connection_detail_signals: &[
        culprit_model::resources::signal_id::SESSION_LENGTH,
        culprit_model::resources::signal_id::THREAD_CACHE_MISSES,
        culprit_model::resources::signal_id::SESSIONS_ABANDONED,
    ],
    omit_large_included_columns: None,
    dead_explains_bloat: None,
};

pub const EVIDENCE_POLICY: EvidencePolicy = EvidencePolicy {
    settings_sources: &[crate::reads::sources::SERVER_VARIABLES.name, crate::reads::sources::GLOBAL_STATUS.name],
    operational_sources: &[crate::reads::sources::REDO_PRESSURE.name],
    per_node_index_usage_source: None,
    counts_cancelled_runs: false,
};
