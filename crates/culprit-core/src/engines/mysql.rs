//! MySQL and MariaDB, told apart by the server's product where they differ.

use super::{NativeEngineSpec, OperationalDashboard, key};
use crate::retained_synthesis::collected_evidence::catalogs;

#[cfg(test)]
mod connection_outcome_tests;

pub(super) struct Mysql;

#[cfg(test)]
pub(crate) use culprit_mysql_knowledge::NON_CONFIG_SETTINGS;
pub(crate) use culprit_mysql_knowledge::analysis_policy::ANALYSIS_POLICY;

impl NativeEngineSpec for Mysql {
    super::provide_policies! {
        catalog: NativeCatalogPolicy,
        checks: NativeChecks,
        cleanup: NativeCleanup,
        evidence: NativeCheckEvidence,
        incidents: NativeIncidentReports,
        operational: NativeOperationalReports,
        pressure: NativePressure,
        replication: NativeReplication,
        samples: NativeSamples,
        scan: NativeScan,
        sections: NativeSections,
        session_census: NativeCensus,
        source_scope: NativeSourceScope,
        source_vocabulary: NativeSourceVocabulary,
    }

    super::decline_policies! {
        cached_plans: NativeCachedPlans,
        commit_pipeline: NativeCommitPipeline,
        diagnostic_inputs: NativeDiagnosticInputs,
        digest: NativeDigest,
        history: NativeHistory,
        publication: NativeOperationalPublication,
        query_history: NativeQueryHistory,
        requests: NativeRequests,
        retained_settings: NativeRetainedSettings,
        snapshot_redaction: NativeSnapshotRedaction,
        statements: NativeStatementCounters,
    }

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        Some(culprit_mysql_knowledge::catalog::EDITOR_CATALOG)
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        Some(&culprit_mysql_portable::PROFILE)
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_mysql_knowledge::catalog::TableEngines::default())
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
        Some(self)
    }

    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_mysql_knowledge::sql_lint::CONTRIBUTION
    }

    fn terminal_history_wording(&self) -> Option<culprit_model::workload::TerminalHistoryWording> {
        None
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        &culprit_mysql_knowledge::wait_policy::RULES
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        &culprit_mysql_knowledge::wait_policy::WAITS
    }
}

impl super::NativeSections for Mysql {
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

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        Some(&culprit_mysql_knowledge::jobs::JOBS_SECTION)
    }
}

impl super::NativeSourceScope for Mysql {
    fn permits_failure_history_target(&self, target: &culprit_protocol::CollectionTarget, _source: &str) -> bool {
        matches!(target, culprit_protocol::CollectionTarget::Shared(_))
    }
}

impl super::NativeSamples for Mysql {
    fn claims_counter_set(&self, sample: &culprit_model::native_counters::NativeCounterSet, source: &str) -> bool {
        culprit_mysql_knowledge::reads::native::operational::claims_mysql_counter_set(sample, source)
    }

    fn unscoped_verdict(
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
}

impl super::NativeIncidentReports for Mysql {
    fn missing_read_limitation(
        &self,
        answer: &crate::telemetry::SourceReadAnswer,
    ) -> Option<culprit_model::i18n::Message> {
        matches!(answer, crate::telemetry::SourceReadAnswer::Mysql(_))
            .then(culprit_mysql_knowledge::incident_history::missing_metadata_lock_context)
    }
}

impl super::NativeOperationalReports for Mysql {
    fn explain_local_report(
        &self,
        kind: crate::LocalCaptureAnalysisKind,
        read: &crate::telemetry::VerifiedOperationalRead,
        _context: culprit_protocol::NativeReadContext,
        _access: culprit_model::engine_access::EngineAccess,
    ) -> culprit_model::Result<crate::LocalSnapshotReport> {
        let crate::LocalCaptureAnalysisKind::Mysql(kind) = kind else {
            return Err(culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()));
        };
        kind.report_from_snapshot(read.as_read()).map(crate::LocalSnapshotReport::Mysql)
    }
}

impl super::NativePressure for Mysql {
    fn worker_pressure_words(&self) -> culprit_checks::worker_pressure::WordsPolicy {
        use culprit_mysql_knowledge::connection_limit_words as connections;
        culprit_checks::worker_pressure::WordsPolicy {
            idle: Some(connections::idle),
            fix: Some(connections::fix),
            queue: None,
        }
    }

    fn connection_outcome_profile(
        &self,
        source: &str,
        counters: &culprit_model::native_counters::NativeCounterSet,
    ) -> Option<culprit_model::resources::ConnectionOutcomeProfile> {
        culprit_mysql_knowledge::operations::connection_outcome_profile(source, counters)
    }
}

impl super::NativeCleanup for Mysql {
    fn check_words(&self) -> Option<culprit_check_kit::maintenance::CleanupWords> {
        Some(culprit_mysql_knowledge::checks::CLEANUP_CHECK_WORDS)
    }
}

impl super::NativeChecks for Mysql {
    fn configuration<'s>(
        &self,
        source: crate::ResolvedSnapshot<'s>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        source.access().require_owner(culprit_mysql_knowledge::ID)?;
        Ok(Some(Box::new(culprit_mysql_knowledge::checks::ConfigDiagnosis)))
    }
}

impl super::NativeCatalogPolicy for Mysql {
    fn partition_policy(&self) -> Option<culprit_check_kit::partition_tail::PartitionPolicy> {
        Some(culprit_check_kit::partition_tail::PartitionPolicy::SequenceCapacity(
            culprit_mysql_knowledge::operations::PARTITION_BOUNDS,
        ))
    }

    fn required_foreign_key_index_note(&self) -> Option<culprit_model::i18n::CatalogKey<'static>> {
        Some(culprit_mysql_portable::REQUIRED_FOREIGN_KEY_NOTE)
    }
}
impl culprit_check_kit::evidence::requirements::EvidenceContribution<crate::SnapshotDraft> for Mysql {
    fn policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_mysql_knowledge::analysis_policy::EVIDENCE_POLICY
    }
}

impl super::NativeCheckEvidence for Mysql {}

impl super::NativeScan for Mysql {
    fn sources(&self) -> &'static culprit_protocol::scan_sources::ScanSources<&'static [&'static str]> {
        crate::source_id::bind_scan_sources!(culprit_mysql_knowledge::reads::sources::SCAN_SOURCES)
    }

    fn has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
        use crate::{SnapshotOptIn::*, facts::mysql};
        match opt_in {
            SessionMemory => mysql::session_memory(snapshot).is_some(),
            NativeFailures => mysql::error_log(snapshot).is_some() || mysql::scheduled_events(snapshot).is_some(),
            RequestMemory | PageWaitTargets | TaskSpace | MemoryFailures | SharedResources => false,
        }
    }
}
impl super::NativeSourceVocabulary for Mysql {
    fn public_statement_error(&self, profile: &culprit_model::Profile, error: &str) -> Option<String> {
        culprit_mysql_knowledge::failure_advice::shared_error_label(profile, error)
    }

    fn declares_native_source(&self, source: &str) -> bool {
        source == culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE
    }

    fn public_evidence_issues(&self, source: &str) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
        culprit_mysql_knowledge::redact::public_evidence_issues(source)
    }

    fn recognizes_public_setting(&self, scope: &str, name: &str) -> bool {
        culprit_mysql_knowledge::settings::recognizes_public_setting(scope, name)
    }

    fn replica_statuses(&self, role: culprit_model::resources::ReplicaRole) -> culprit_model::redact::ReplicaStatuses {
        culprit_mysql_knowledge::redact::replica_statuses(role)
    }

    fn declares_replication_counter(&self, key: &str, native_name: &str) -> bool {
        culprit_mysql_knowledge::replication::declares_counter(key, native_name)
    }
}

impl super::NativeReplication for Mysql {
    fn claims_view(&self, source: &str) -> bool {
        culprit_mysql_knowledge::replication::view_owner(source).is_some()
    }

    fn owns_database_source(&self) -> bool {
        true
    }

    fn channel(&self) -> Option<&'static culprit_check_kit::replication::ChannelTrend> {
        Some(&culprit_mysql_knowledge::replication::CHANNEL_TREND)
    }

    fn lag_advice(&self) -> culprit_checks::replica_lag::NativeAdvice {
        culprit_checks::replica_lag::NativeAdvice {
            stopped: Some(culprit_mysql_knowledge::checks::stopped_replica_advice),
            ..Default::default()
        }
    }

    fn conditions(
        &self,
        row: &crate::telemetry::ReplicationObservation,
    ) -> Vec<culprit_model::replication::ReplicationCondition> {
        let Some((native, _)) = row.native_sample() else { return Vec::new() };
        culprit_mysql_knowledge::replica_view::conditions(&native).unwrap_or_default()
    }

    fn describe<'a>(&self, row: &'a crate::telemetry::ReplicationObservation) -> Option<super::ReplicationDetails<'a>> {
        let (native, _) = row.native_sample()?;
        let details = culprit_mysql_knowledge::replica_view::explain(&native, || {
            let condition = crate::telemetry::mysql_purged_gtids_from_observation(row)?;
            Some((condition.explanation(), condition.investigation()))
        })?;
        Some((details, None))
    }
}

impl super::NativeCensus for Mysql {
    fn census_participant_databases<'a>(
        &self,
        row: &'a crate::telemetry::ActivityObservation,
    ) -> (Option<&'a str>, Option<&'a str>, Option<&'a str>) {
        let Some(crate::telemetry::SessionNativeContext::Mysql(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        else {
            return (None, None, None);
        };
        native.census_databases()
    }

    fn append_session_census_fields(
        &self,
        row: &crate::telemetry::ActivityObservation,
        fields: &mut Vec<culprit_protocol::reports::session_census_report::SessionCensusField>,
    ) {
        if let Some(crate::telemetry::SessionNativeContext::Mysql(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        {
            native.append_census_fields(fields);
        }
    }

    fn project_session_client<'a>(
        &self,
        row: &'a crate::telemetry::ActivityObservation,
    ) -> Option<culprit_checks::views::session_census::client_groups::SessionFacts<'a>> {
        use culprit_checks::views::session_census::client_groups::SessionTimes;
        let context = row.session_context.as_deref()?;
        let crate::telemetry::SessionNativeContext::Mysql(native) = context.native.as_deref()? else {
            return None;
        };
        Some(crate::analysis::views::session_census::build_session_facts(
            row,
            context,
            native.client_database(row.command.as_deref())?,
            SessionTimes::Unavailable,
            None,
        ))
    }
}

impl super::NativeSettings for Mysql {
    fn project(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        observation: &culprit_protocol::settings::SettingObservation,
    ) -> Option<culprit_model::catalog::Setting> {
        culprit_mysql_knowledge::settings::project(format.mysql_flavor()?, observation)
    }

    fn product_version(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        version: &str,
    ) -> Option<(&'static str, String)> {
        culprit_mysql_knowledge::settings::product_version(format.mysql_flavor()?, version)
    }

    fn product_label(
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

impl catalogs::CatalogProjection for culprit_mysql_knowledge::catalog::TableEngines {
    fn project(
        &mut self,
        catalog: &mut catalogs::CatalogContext,
        native: &crate::telemetry::StateSnapshotDescription,
        input: u16,
        original: &crate::evidence::NativeProjection<'_>,
    ) -> culprit_model::Result<()> {
        let Some(database) = original.source().target.database() else {
            catalog.record_partial_catalog_issue();
            return Ok(());
        };
        let projected = self.project_dataset(
            &native.dataset,
            database.database.as_str(),
            catalogs::bindings::catalog_points(original),
            catalogs::bindings::catalog_definitions(original),
        );
        catalog.bind_projection(native.dataset, input, projected)
    }
}

#[cfg(test)]
mod settings_policy_tests {
    use super::{ANALYSIS_POLICY, NON_CONFIG_SETTINGS};

    #[test]
    fn analysis_policy_uses_knowledge_non_config_settings() {
        assert_eq!(ANALYSIS_POLICY.non_config_settings, NON_CONFIG_SETTINGS);
    }
}
