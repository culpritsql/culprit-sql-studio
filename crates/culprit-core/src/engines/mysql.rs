//! MySQL and MariaDB, told apart by the server's product where they differ.

use super::{
    ExistingIndexAdvice, ExistingIndexChange, MissingWaitEvidence, NativeEngineSpec, OperationalDashboard, key,
};
use crate::retained_synthesis::collected_evidence::catalogs;
use culprit_model::SettingChange;

#[cfg(test)]
mod connection_outcome_tests;

pub(super) struct Mysql;

const ARCHIVE_PLACEHOLDERS: &[&str] = &{
    const SOURCES: &[culprit_model::coverage::Source] = culprit_mysql_knowledge::reads::sources::ALL;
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

pub(crate) static ANALYSIS_POLICY: culprit_check_kit::engine_policy::EngineAnalysisPolicy =
    culprit_check_kit::engine_policy::EngineAnalysisPolicy {
        id: &culprit_mysql_portable::ID,
        plan: &PLAN_ANALYSIS_POLICY,
        brief_rules: &culprit_mysql_portable::BRIEF_RULES,
        non_config_settings: &["performance_schema_digest_lost"],
        short_plan_rule_labels: culprit_mysql_knowledge::plan_labels::SHORT_PLAN_RULE_LABELS,
        connection_detail_signals: &[
            culprit_model::resources::signal_id::SESSION_LENGTH,
            culprit_model::resources::signal_id::THREAD_CACHE_MISSES,
            culprit_model::resources::signal_id::SESSIONS_ABANDONED,
        ],
    };

impl NativeEngineSpec for Mysql {
    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_mysql_knowledge::sql_lint::CONTRIBUTION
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

    fn replica_statuses(&self, role: culprit_model::resources::ReplicaRole) -> super::ReplicaStatuses {
        if role == culprit_model::resources::ReplicaRole::ThisServer {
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
        catalog: culprit_checks::indexes::AdmittedCatalog<'a>,
    ) -> culprit_model::error::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        use crate::analysis::checks::mysql::{cluster_health, missing_histogram, row_lock_waits};
        let base = catalog.base();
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
        access: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        access.require_owner(&snapshot.server.engine)?;
        access.require_owner(culprit_mysql_knowledge::ID)?;
        Ok(Some(Box::new(culprit_mysql_knowledge::checks::ConfigDiagnosis)))
    }

    fn recognizes_public_setting(&self, scope: &str, name: &str) -> bool {
        culprit_mysql_knowledge::settings::recognizes_public_setting(scope, name)
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        Some(&culprit_mysql_portable::PROFILE)
    }

    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::{SnapshotOptIn::*, source_id};
        use culprit_mysql_knowledge::jobs::SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE;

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

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        Some(culprit_mysql_knowledge::catalog::EDITOR_CATALOG)
    }

    fn commit_counter_kind(
        &self,
        source: &str,
        _set: &culprit_model::native_counters::NativeCounterSet,
        counter: &culprit_model::native_counters::NativeCounterSample,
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
            empty_status: culprit_model::reports::dashboard::TileStatus::Good,
            empty_message: key!("view.dashboard.replication.none_mysql"),
        }
    }

    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::InstrumentedWaits
    }

    fn native_wait_class(&self, native_type: &str) -> Option<culprit_model::waits::WaitClass> {
        culprit_mysql_knowledge::activity::wait_instrument(native_type).map(|(class, _)| class)
    }

    fn connection_outcome_profile(
        &self,
        source: &str,
        counters: &culprit_model::native_counters::NativeCounterSet,
    ) -> Option<culprit_model::resources::ConnectionOutcomeProfile> {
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
        _scope: culprit_model::waits::WaitScope,
        _io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        culprit_mysql_knowledge::checks::wait_report_notes(&snapshot.server)
    }
}
