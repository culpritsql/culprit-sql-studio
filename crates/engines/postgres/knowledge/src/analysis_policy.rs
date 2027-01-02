//! PostgreSQL plan, statement, and evidence analysis policies.

use culprit_check_kit::SharedCheck;
use culprit_check_kit::engine_policy::{EngineAnalysisPolicy, PlanAnalysisPolicy};
use culprit_check_kit::evidence::requirements::{EvidencePolicy, NeededBy, OwnAnswer, PostureMeasure, RoomForRequests};
use culprit_postgres_portable as portable;

pub static PLAN_ANALYSIS_POLICY: PlanAnalysisPolicy = PlanAnalysisPolicy {
    insight_rules: crate::plan_labels::PLAN_RULES,
    part_table_kind: Some(portable::CHUNK_TABLE_KIND),
    preserved_table_kinds: portable::PRESERVED_TABLE_KINDS,
    ..PlanAnalysisPolicy::DEFAULT
};

pub static ANALYSIS_POLICY: EngineAnalysisPolicy = EngineAnalysisPolicy {
    id: &portable::ID,
    // pg_stat_statements records durations without per-statement network wait times.
    opt_in_checks: &[
        SharedCheck::AuditDisabled,
        SharedCheck::BackupRetentionShort,
        SharedCheck::BigResult,
        SharedCheck::ChattyQuery,
        SharedCheck::Config,
        SharedCheck::ConnectionChurn,
        SharedCheck::Deadlocks,
        SharedCheck::DuplicateIndex,
        SharedCheck::FilteredScan,
        SharedCheck::HeldCleanup,
        SharedCheck::IntegrityCheckOverdue,
        SharedCheck::LargeRows,
        SharedCheck::LogVolume,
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
        SharedCheck::ReplicaLag,
        SharedCheck::ScanHeavy,
        SharedCheck::SequenceCapacity,
        SharedCheck::SlowStorage,
        SharedCheck::StaleStatistics,
        SharedCheck::UnencryptedConnections,
        SharedCheck::UnindexedForeignKey,
        SharedCheck::UnusedIndex,
        SharedCheck::WorkerPressure,
    ],
    connection_churn: Some(&crate::connection_churn::RULE),
    statements: crate::settings::STATEMENT_POLICY,
    recorded_statements: Some(&crate::recorded_statement::QueryIds),
    large_value_advice: Some(&crate::json_columns::ADVICE),
    large_value_storage: Some(culprit_model::catalog_key!("check.large_rows.storage.postgres")),
    audit_log: Some(culprit_model::catalog_key!("check.audit_log.postgres")),
    assess_statistics: crate::stale_statistics::assess,
    foreign_key_words: crate::index_advice::FOREIGN_KEYS,
    new_index_cost: |table_kind| {
        (table_kind == Some(portable::PARTITIONED_TABLE_KIND)).then_some(crate::index_advice::PARTITIONED_INDEX)
    },
    turn_on_page_checksums: Some(crate::settings::TURN_ON_CHECKSUMS),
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
    declared: crate::scan_sources::ALL,
    settings_sources: &[(crate::scan_sources::ADVICE_SETTINGS.name, NeededBy::Every)],
    operational_sources: crate::scan_sources::OPERATIONAL_COUNTER_SOURCES,
    room_for_requests: Some(RoomForRequests::ConnectionsNow { source: crate::scan_sources::CONNECTIONS.name }),
    per_node_index_usage_source: None,
    counts_cancelled_runs: false,
    own_answers: &[(
        OwnAnswer::Posture(PostureMeasure::TransportEncryption),
        crate::scan_sources::UNENCRYPTED_SESSIONS.name,
    )],
};
