//! MySQL and MariaDB plan, statement, and evidence analysis policies.

use culprit_check_kit::SharedCheck;
use culprit_check_kit::engine_policy::{EngineAnalysisPolicy, ForeignKeyWords, PlanAnalysisPolicy};
use culprit_check_kit::evidence::requirements::{EvidencePolicy, NeededBy, RoomForRequests};

pub static PLAN_ANALYSIS_POLICY: PlanAnalysisPolicy = PlanAnalysisPolicy {
    insight_rules: crate::plan_labels::PLAN_RULES,
    complete_plan: crate::plan_catalog::complete,
    ..PlanAnalysisPolicy::DEFAULT
};

pub static ANALYSIS_POLICY: EngineAnalysisPolicy = EngineAnalysisPolicy {
    id: &culprit_mysql_portable::ID,
    // Digest and slow-log summaries lack per-statement network wait time.
    opt_in_checks: &[
        SharedCheck::AuditDisabled,
        SharedCheck::BackupRetentionShort,
        SharedCheck::BigResult,
        SharedCheck::ChattyQuery,
        SharedCheck::Config,
        SharedCheck::ConnectionChurn,
        SharedCheck::ContentionShare,
        SharedCheck::Deadlocks,
        SharedCheck::DuplicateIndex,
        SharedCheck::FailingQuery,
        SharedCheck::FilteredScan,
        SharedCheck::GrowingWork,
        SharedCheck::HeldCleanup,
        SharedCheck::IntegrityCheckOverdue,
        SharedCheck::OperationalErrors,
        SharedCheck::OverIndexed,
        SharedCheck::OverlappingIndex,
        SharedCheck::PasswordAuthEnabled,
        SharedCheck::PlanInsights,
        SharedCheck::PlanWarnings,
        SharedCheck::PublicEndpoint,
        SharedCheck::Regression,
        SharedCheck::RepeatedRequest,
        SharedCheck::ReplicaLag,
        SharedCheck::ScanHeavy,
        SharedCheck::SequenceCapacity,
        SharedCheck::SlowStorage,
        SharedCheck::UnencryptedConnections,
        SharedCheck::UnindexedForeignKey,
        SharedCheck::UnusedIndex,
        SharedCheck::WorkShare,
        SharedCheck::WorkerPressure,
    ],
    connection_churn: Some(&crate::connection_churn::RULE),
    statements: crate::failure_advice::STATEMENT_POLICY,
    recorded_statements: Some(&crate::recorded_statements::DigestStatements),
    large_value_advice: None,
    large_value_storage: None,
    audit_log: Some(culprit_model::catalog_key!("check.audit_log.mysql")),
    assess_statistics: |_| Default::default(),
    foreign_key_words: ForeignKeyWords::NONE,
    new_index_cost: |_| None,
    turn_on_page_checksums: Some(crate::settings::TURN_ON_CHECKSUMS),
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
    declared: crate::reads::sources::ALL,
    settings_sources: &[
        (crate::reads::sources::SERVER_VARIABLES.name, NeededBy::Every),
        (crate::reads::sources::GLOBAL_STATUS.name, NeededBy::Every),
    ],
    operational_sources: &[crate::reads::sources::REDO_PRESSURE.name],
    room_for_requests: Some(RoomForRequests::MostConnections),
    per_node_index_usage_source: None,
    counts_cancelled_runs: false,
    plan_cache_source: None,
};
