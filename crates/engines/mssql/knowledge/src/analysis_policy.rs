//! SQL Server plan, statement, and evidence analysis policies.

use culprit_check_kit::SharedCheck;
use culprit_check_kit::engine_policy::{
    EngineAnalysisPolicy, ForeignKeyWords, PlanAnalysisPolicy, StatisticsMaintenance,
};
use culprit_check_kit::evidence::requirements::{EvidencePolicy, NeededBy, OwnAnswer, PostureMeasure, RoomForRequests};
use culprit_mssql_portable as portable;

use crate::read_sources::{catalog, query_store};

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
        SharedCheck::LargeRows,
        SharedCheck::LogVolume,
        SharedCheck::NetworkWait,
        SharedCheck::OperationalErrors,
        SharedCheck::OverIndexed,
        SharedCheck::OverlappingIndex,
        SharedCheck::PasswordAuthEnabled,
        SharedCheck::PlanInsights,
        SharedCheck::PlanWarnings,
        SharedCheck::PlanningTime,
        SharedCheck::PublicEndpoint,
        SharedCheck::Regression,
        SharedCheck::RepeatedRequest,
        SharedCheck::RepeatedWait,
        SharedCheck::ReplicaLag,
        SharedCheck::SequenceCapacity,
        SharedCheck::SlowStorage,
        SharedCheck::StaleStatistics,
        SharedCheck::UnencryptedConnections,
        SharedCheck::UnindexedForeignKey,
        SharedCheck::UnusedIndex,
        SharedCheck::WorkShare,
        SharedCheck::WorkerPressure,
    ],
    connection_churn: Some(&crate::connection_churn::RULE),
    statements: crate::error_capture::STATEMENT_POLICY,
    recorded_statements: Some(&crate::statement_family::QueryStoreStatements),
    large_value_advice: None,
    large_value_storage: Some(culprit_model::catalog_key!("check.large_rows.storage.mssql")),
    audit_log: Some(culprit_model::catalog_key!("check.audit_log.mssql")),
    assess_statistics: crate::stale_statistics::assess,
    foreign_key_words: ForeignKeyWords::NONE,
    new_index_cost: |_| None,
    turn_on_page_checksums: None,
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
    declared: crate::sources::ALL,
    // Only this case needs more than the settings themselves: the number of processors.
    settings_sources: &[
        (
            crate::resources::processor::PROCESSOR_TOPOLOGY_SOURCE,
            NeededBy::Only(&[crate::config_check::subjects::MAXDOP]),
        ),
        (catalog::DATABASE_SETTINGS.id, NeededBy::Group(crate::config_check::subjects::OF_THE_DATABASE)),
        (catalog::SCOPED_SETTINGS.id, NeededBy::Group(crate::config_check::subjects::OF_THE_SCOPED_CONFIGURATION)),
        (catalog::SERVER_SETTINGS.id, NeededBy::Group(crate::config_check::subjects::OF_THE_SERVER)),
        (query_store::QUERY_STORE_SETTINGS.id, NeededBy::Group(crate::config_check::subjects::OF_QUERY_STORE)),
    ],
    operational_sources: &[],
    room_for_requests: Some(RoomForRequests::Queue {
        waiting: culprit_model::resources::signal_id::THREADPOOL_WAITING,
        waited: culprit_model::resources::signal_id::THREADPOOL_WAIT_MS,
    }),
    per_node_index_usage_source: None,
    counts_cancelled_runs: true,
    own_answers: &[
        (OwnAnswer::PlanCache, crate::read_sources::query_store::PLAN_CACHE_USE.id),
        (OwnAnswer::Posture(PostureMeasure::BackupRetention), crate::backup_history::SOURCE),
    ],
};
