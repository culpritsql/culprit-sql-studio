//! MySQL and MariaDB, told apart by the server's product where they differ.

use super::{
    EditorCatalogQueries, ExistingIndexAdvice, ExistingIndexChange, MissingWaitEvidence, NativeEngineSpec,
    OperationalDashboard, SettingChange, key,
};
use crate::retained_synthesis::collected_evidence::catalogs;

#[cfg(test)]
mod connection_outcome_tests;
mod sql_lint;

pub(super) struct Mysql;

const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: "/* culprit */ SELECT c.TABLE_SCHEMA, c.TABLE_NAME, t.TABLE_TYPE, c.COLUMN_NAME, c.COLUMN_TYPE
               FROM information_schema.COLUMNS c
               JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
              WHERE c.TABLE_SCHEMA = DATABASE()
              ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME, c.ORDINAL_POSITION",
    databases: "/* culprit */ SELECT SCHEMA_NAME FROM information_schema.SCHEMATA
              WHERE SCHEMA_NAME NOT IN ('mysql', 'sys', 'performance_schema', 'information_schema') ORDER BY SCHEMA_NAME",
    supplemental: None,
};

const ARCHIVE_PLACEHOLDERS: &[&str] = &{
    const SOURCES: &[crate::Source] = culprit_mysql_knowledge::reads::sources::ALL;
    const OWNED_COUNT: usize = SOURCES.len() - 1;
    let mut owned = [""; OWNED_COUNT];
    let mut next = 0;
    let mut index = 0;
    while index < SOURCES.len() {
        let name = SOURCES[index].name;
        // The framework supplies query logs. MySQL's Galera report carries independent coverage.
        if !same_source_name(name.as_bytes(), culprit_mysql_knowledge::reads::GALERA_SOURCE.as_bytes()) {
            owned[next] = name;
            next += 1;
        }
        index += 1;
    }
    assert!(next == OWNED_COUNT);
    crate::source_id::ordered_archive_sources::<{ OWNED_COUNT + crate::source_id::ARCHIVE_FRAMEWORK_SOURCES.len() }>(
        &owned,
    )
};

const fn same_source_name(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

static PLAN_ANALYSIS_POLICY: culprit_check_kit::engine_policy::PlanAnalysisPolicy =
    culprit_check_kit::engine_policy::PlanAnalysisPolicy {
        expands_possible_keys: true,
        ..culprit_check_kit::engine_policy::PlanAnalysisPolicy::DEFAULT
    };

const SHORT_PLAN_RULE_LABELS: &[culprit_check_kit::plan_rule_labels::RuleLabel] = &[
    (
        culprit_model::plan::PlanRuleId::from_static("join-buffer"),
        culprit_model::catalog_key!("view.dashboard.plans.rule.join_buffer"),
    ),
    (
        culprit_model::plan::PlanRuleId::from_static("temp-table-sort"),
        culprit_model::catalog_key!("view.dashboard.plans.rule.temp_table_sort"),
    ),
    (
        culprit_model::plan::PlanRuleId::from_static("index-ignored"),
        culprit_model::catalog_key!("view.dashboard.plans.rule.index_ignored"),
    ),
];

pub(crate) static ANALYSIS_POLICY: culprit_check_kit::engine_policy::EngineAnalysisPolicy =
    culprit_check_kit::engine_policy::EngineAnalysisPolicy {
        id: &culprit_mysql_portable::ID,
        plan: &PLAN_ANALYSIS_POLICY,
        brief_rules: &culprit_mysql_portable::BRIEF_RULES,
        non_config_settings: &["performance_schema_digest_lost"],
        short_plan_rule_labels: SHORT_PLAN_RULE_LABELS,
        connection_detail_signals: &[
            crate::signal_id::SESSION_LENGTH,
            crate::signal_id::THREAD_CACHE_MISSES,
            crate::signal_id::SESSIONS_ABANDONED,
        ],
    };

impl NativeEngineSpec for Mysql {
    fn sql_lint_contribution(&self) -> &'static culprit_checks::sql_lint::SqlLintContribution {
        &sql_lint::CONTRIBUTION
    }

    fn declares_replication_counter(&self, key: &str, native_name: &str) -> bool {
        culprit_mysql_knowledge::replication::declares_counter(key, native_name)
    }

    fn public_evidence_issues(&self, source: &str) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
        culprit_mysql_knowledge::redact::public_evidence_issues(source)
    }

    fn declares_native_source(&self, source: &str) -> bool {
        source == culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE
    }

    fn replica_statuses(&self, role: crate::ReplicaRole) -> super::ReplicaStatuses {
        if role == crate::ReplicaRole::ThisServer {
            super::ReplicaStatuses { states: &["No", "Connecting"], ..Default::default() }
        } else {
            super::ReplicaStatuses::default()
        }
    }

    fn signal_rules(&self) -> &'static [culprit_model::resources::SignalRule] {
        culprit_mysql_portable::SIGNAL_RULES
    }

    fn required_foreign_key_index_note(&self) -> Option<culprit_model::i18n::CatalogKey<'static>> {
        Some(culprit_mysql_portable::REQUIRED_FOREIGN_KEY_NOTE)
    }

    fn plan_rule_labels(&self) -> &'static [culprit_check_kit::plan_rule_labels::RuleLabel] {
        culprit_mysql_portable::plan::PLAN_RULE_LABELS
    }

    fn evidence_policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_check_kit::evidence::requirements::EvidencePolicy {
            settings_sources: &[
                culprit_mysql_knowledge::reads::sources::SERVER_VARIABLES.name,
                culprit_mysql_knowledge::reads::sources::GLOBAL_STATUS.name,
            ],
            per_node_index_usage_source: None,
        }
    }

    fn replication_channel(&self) -> Option<&'static culprit_check_kit::replication::ChannelTrend> {
        Some(&culprit_mysql_knowledge::replication::CHANNEL_TREND)
    }

    fn cleanup_check_words(&self) -> Option<culprit_check_kit::maintenance::CleanupWords> {
        Some(culprit_mysql_knowledge::checks::CLEANUP_CHECK_WORDS)
    }

    fn replica_lag_advice(&self) -> culprit_checks::replica_lag::NativeAdvice {
        culprit_checks::replica_lag::NativeAdvice {
            stopped: Some(culprit_mysql_knowledge::checks::stopped_replica_advice),
            ..Default::default()
        }
    }

    fn prepared_owner_checks<'a>(
        &self,
        source: crate::ResolvedSnapshot<'a>,
        base: &'a crate::SnapshotBase,
    ) -> crate::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        use crate::analysis::checks::mysql::{cluster_health, missing_histogram, row_lock_waits};
        Ok(vec![
            Box::new(cluster_health::bind(source, base)),
            Box::new(row_lock_waits::bind(source, base)),
            Box::new(missing_histogram::bind(source, base)),
        ])
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_mysql_knowledge::catalog::TableEngines::default())
    }

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        Some(&culprit_mysql_knowledge::jobs::JOBS_SECTION)
    }

    fn configuration_check<'s>(
        &self,
        snapshot: &'s crate::SnapshotDraft,
        access: crate::EngineAccess,
        _plans: crate::CheckPlans<'_>,
    ) -> crate::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        access.require_owner(&snapshot.server.engine)?;
        access.require_owner(culprit_mysql_knowledge::ID)?;
        Ok(Some(Box::new(culprit_mysql_knowledge::checks::ConfigDiagnosis)))
    }

    fn recognizes_public_setting(&self, scope: &str, name: &str) -> bool {
        culprit_mysql_knowledge::settings::recognizes_public_setting(scope, name)
    }

    fn record_profile(&self) -> Option<&'static super::Profile> {
        Some(&culprit_mysql_portable::PROFILE)
    }

    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::telemetry::MYSQL_SCHEDULED_EVENTS_SOURCE;
        use crate::{SnapshotOptIn::*, source_id};

        match opt_in {
            SharedResources => &[source_id::SHARED_RESOURCE_DETAILS],
            RequestMemory => &[source_id::CURRENT_REQUEST_MEMORY],
            SessionMemory => &[source_id::SESSION_MEMORY],
            PageWaitTargets => &[],
            TaskSpace => &[],
            MemoryFailures => &[],
            NativeFailures => &[source_id::NATIVE_FAILURES, MYSQL_SCHEDULED_EVENTS_SOURCE],
        }
    }

    fn snapshot_opt_in_has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
        use crate::{SnapshotOptIn::*, facts::mysql};
        match opt_in {
            SessionMemory => mysql::session_memory(snapshot).is_some(),
            NativeFailures => mysql::error_log(snapshot).is_some() || mysql::scheduled_events(snapshot).is_some(),
            RequestMemory | PageWaitTargets | TaskSpace | MemoryFailures | SharedResources => false,
        }
    }

    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        Some(EDITOR_CATALOG)
    }

    fn commit_counter_kind(
        &self,
        source: &str,
        _set: &crate::telemetry::NativeCounterSet,
        counter: &crate::telemetry::NativeCounterSample,
    ) -> Option<crate::CommitPipelineCounterKind> {
        culprit_mysql_knowledge::operations::redo_counter(source, counter).map(|meaning| {
            use crate::CommitPipelineCounterKind as Kind;
            use culprit_mysql_knowledge::operations::RedoCounter;
            match meaning {
                RedoCounter::WrittenBytes => Kind::WrittenBytes,
                RedoCounter::BufferWaits => Kind::LogBufferWaits,
            }
        })
    }

    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Good,
            empty_message: key!("view.dashboard.replication.none_mysql"),
        }
    }

    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::InstrumentedWaits
    }

    fn native_wait_class(&self, native_type: &str) -> Option<crate::telemetry::WaitClass> {
        culprit_mysql_knowledge::activity::wait_instrument(native_type).map(|(class, _)| class)
    }

    fn connection_outcome_profile(
        &self,
        source: &str,
        counters: &crate::telemetry::NativeCounterSet,
    ) -> Option<crate::ConnectionOutcomeProfile> {
        culprit_mysql_knowledge::operations::connection_outcome_profile(source, counters)
    }

    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        if !change.index.is_disabled {
            return change
                .separate_index(|| culprit_mysql_knowledge::histograms::cannot_include_columns(change.server()));
        }
        let index = change.index;
        let fix = culprit_mysql_knowledge::histograms::restore_index_visibility(
            change.server(),
            &index.schema,
            &index.table,
            &index.name,
        );
        change.restore(fix.sql, fix.summary)
    }

    fn wait_report_notes(
        &self,
        snapshot: &crate::SnapshotDraft,
        _scope: crate::WaitScope,
        _io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        culprit_mysql_knowledge::checks::wait_report_notes(&snapshot.server)
    }
}
