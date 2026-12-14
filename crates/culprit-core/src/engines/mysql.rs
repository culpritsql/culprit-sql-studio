//! MySQL and MariaDB, told apart by the server's product where they differ.

use super::{NativeEngineSpec, OperationalDashboard, key};
use crate::retained_synthesis::collected_evidence::catalogs;

#[cfg(test)]
mod connection_outcome_tests;

pub(super) struct Mysql;

static PLAN_ANALYSIS_POLICY: culprit_check_kit::engine_policy::PlanAnalysisPolicy =
    culprit_check_kit::engine_policy::PlanAnalysisPolicy {
        insight_rules: culprit_mysql_knowledge::plan_labels::PLAN_RULES,
        expands_possible_keys: true,
        ..culprit_check_kit::engine_policy::PlanAnalysisPolicy::DEFAULT
    };

pub(crate) static ANALYSIS_POLICY: culprit_check_kit::engine_policy::EngineAnalysisPolicy =
    culprit_check_kit::engine_policy::EngineAnalysisPolicy {
        id: &culprit_mysql_portable::ID,
        statements: culprit_mysql_knowledge::failure_advice::STATEMENT_POLICY,
        large_value_advice: None,
        assess_statistics: |_| Default::default(),
        foreign_key_words: culprit_check_kit::engine_policy::ForeignKeyWords::NONE,
        new_index_cost: None,
        modify_existing_index: culprit_mysql_knowledge::index_advice::modify_existing_index,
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
    fn partition_policy(&self) -> Option<culprit_check_kit::partition_tail::PartitionPolicy> {
        Some(culprit_check_kit::partition_tail::PartitionPolicy::SequenceCapacity(
            culprit_mysql_knowledge::operations::PARTITION_BOUNDS,
        ))
    }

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
        _scan: &culprit_check_kit::Scan<'a>,
        catalog: culprit_checks::indexes::AdmittedCatalog<'a>,
    ) -> culprit_model::error::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        use crate::analysis::checks::mysql::{cluster_health, missing_histogram, row_lock_waits};
        let base = catalog.base();
        Ok(vec![
            Box::new(cluster_health::bind(source, base)),
            Box::new(row_lock_waits::bind()),
            Box::new(missing_histogram::bind(source, base)?),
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

    fn scan_sources(&self) -> &'static culprit_protocol::scan_sources::ScanSources<&'static [&'static str]> {
        crate::source_id::bind_scan_sources!(culprit_mysql_knowledge::reads::sources::SCAN_SOURCES)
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

    fn operational_dashboard(
        &self,
        input: &OperationalDashboard<'_>,
    ) -> culprit_checks::views::dashboard::health::OperationalTiles {
        let mut tiles = input.readings.replica_lag(
            &input.findings,
            Some(crate::source_id::GLOBAL_STATUS),
            culprit_model::reports::dashboard::TileStatus::Good,
            key!("view.dashboard.replication.none_mysql"),
        );
        tiles.connection_source = Some(crate::source_id::CONNECTIONS);
        tiles
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        &culprit_mysql_knowledge::wait_policy::RULES
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        &culprit_mysql_knowledge::wait_policy::WAITS
    }

    fn connection_outcome_profile(
        &self,
        source: &str,
        counters: &culprit_model::native_counters::NativeCounterSet,
    ) -> Option<culprit_model::resources::ConnectionOutcomeProfile> {
        culprit_mysql_knowledge::operations::connection_outcome_profile(source, counters)
    }
}
