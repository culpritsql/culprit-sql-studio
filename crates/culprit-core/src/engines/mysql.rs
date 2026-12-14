//! MySQL and MariaDB, told apart by the server's product where they differ.

use super::{NativeEngineSpec, OperationalDashboard, key};
use crate::retained_synthesis::collected_evidence::catalogs;

#[cfg(test)]
mod connection_outcome_tests;

pub(super) struct Mysql;

pub(crate) use culprit_mysql_knowledge::analysis_policy::ANALYSIS_POLICY;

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

    fn public_statement_error(&self, profile: &culprit_model::Profile, error: &str) -> Option<String> {
        culprit_mysql_knowledge::failure_advice::shared_error_label(profile, error)
    }

    fn declares_native_source(&self, source: &str) -> bool {
        source == culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE
    }

    fn replica_statuses(&self, role: culprit_model::resources::ReplicaRole) -> culprit_model::redact::ReplicaStatuses {
        culprit_mysql_knowledge::redact::replica_statuses(role)
    }

    fn required_foreign_key_index_note(&self) -> Option<culprit_model::i18n::CatalogKey<'static>> {
        Some(culprit_mysql_portable::REQUIRED_FOREIGN_KEY_NOTE)
    }

    fn evidence_policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_mysql_knowledge::analysis_policy::EVIDENCE_POLICY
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

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_mysql_knowledge::catalog::TableEngines::default())
    }

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        Some(&culprit_mysql_knowledge::jobs::JOBS_SECTION)
    }

    fn configuration_check<'s>(
        &self,
        source: crate::ResolvedSnapshot<'s>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        source.access().require_owner(culprit_mysql_knowledge::ID)?;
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

    fn claims_counter_set(&self, sample: &culprit_model::native_counters::NativeCounterSet, source: &str) -> bool {
        culprit_mysql_knowledge::reads::native::operational::claims_mysql_counter_set(sample, source)
    }

    fn unscoped_operational_sample_verdict(
        &self,
        source: &crate::telemetry::CollectionDescription,
        row: &crate::Observation,
    ) -> culprit_model::Result<Option<bool>> {
        if let Some(accepted) = source.mysql_sample_verdict(row) {
            return Ok(Some(accepted));
        }
        Ok(match &row.body {
            crate::ObservationBody::CounterSet(sample) => {
                Some(culprit_mysql_knowledge::reads::native::operational::counter_set_fits(
                    &source.target,
                    source.observation.collection(),
                    row.source.as_str(),
                    sample,
                ))
            }
            crate::ObservationBody::OperationalSpace(_) => Some(false),
            _ => None,
        })
    }

    fn owns_database_replication(&self) -> bool {
        true
    }

    fn permits_failure_history_target(&self, target: &culprit_protocol::CollectionTarget, _source: &str) -> bool {
        matches!(target, culprit_protocol::CollectionTarget::Shared(_))
    }

    fn claims_replication_view(&self, source: &str) -> bool {
        culprit_mysql_knowledge::replication::view_owner(source).is_some()
    }

    fn project_settings_format(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        observation: &culprit_protocol::settings::SettingObservation,
    ) -> Option<culprit_model::catalog::Setting> {
        culprit_mysql_knowledge::settings::project(format.mysql_flavor()?, observation)
    }

    fn settings_format_product_version(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        version: &str,
    ) -> Option<(&'static str, String)> {
        culprit_mysql_knowledge::settings::product_version(format.mysql_flavor()?, version)
    }

    fn settings_format_product_label(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        product: &culprit_model::products::ProductDescriptor,
        version: &str,
    ) -> String {
        if format.mysql_flavor().is_some() {
            culprit_mysql_portable::version::product_label(product, version)
        } else {
            format!("{} {version}", product.label)
        }
    }
}
