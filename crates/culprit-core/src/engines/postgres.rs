//! PostgreSQL, including the managed services (RDS, Aurora, Azure, Cloud SQL).

use super::{NativeEngineSpec, OperationalDashboard, key};
use crate::retained_synthesis::collected_evidence::catalogs;

use culprit_postgres_portable as portable;

pub(super) struct Postgres;

pub(crate) use culprit_postgres_knowledge::analysis_policy::ANALYSIS_POLICY;

impl NativeEngineSpec for Postgres {
    fn partition_policy(&self) -> Option<culprit_check_kit::partition_tail::PartitionPolicy> {
        Some(culprit_check_kit::partition_tail::PartitionPolicy::TableBloat(
            culprit_postgres_knowledge::family::partition_bound::BOUNDS,
        ))
    }

    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_postgres_knowledge::sql_lint::CONTRIBUTION
    }

    fn public_evidence_issues(&self, source: &str) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
        culprit_postgres_knowledge::redact::public_evidence_issues(source)
    }

    fn declares_native_source(&self, source: &str) -> bool {
        culprit_postgres_knowledge::retention::declares_source(source)
            || culprit_postgres_knowledge::replication::declares_source(source)
    }

    fn transaction_states(&self) -> &'static [&'static str] {
        culprit_postgres_knowledge::redact::TRANSACTION_STATES
    }

    fn declares_replication_counter(&self, key: &str, native_name: &str) -> bool {
        culprit_postgres_knowledge::replication::declares_counter(key, native_name)
    }

    fn replica_statuses(&self, role: culprit_model::resources::ReplicaRole) -> culprit_model::redact::ReplicaStatuses {
        culprit_postgres_knowledge::redact::replica_statuses(role)
    }

    fn evidence_policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_postgres_knowledge::analysis_policy::EVIDENCE_POLICY
    }

    fn configuration_applicability_problem(&self, snapshot: &crate::SnapshotDraft) -> Option<String> {
        culprit_postgres_knowledge::settings::cohort::settings_problem(&snapshot.postgres_configuration()?)
    }

    fn replication_channel(&self) -> Option<&'static culprit_check_kit::replication::ChannelTrend> {
        Some(&culprit_postgres_knowledge::replication::CHANNEL_TREND)
    }

    fn cleanup_check_evidence(
        &self,
        source: crate::ResolvedSnapshot<'_>,
    ) -> culprit_model::error::Result<Vec<culprit_check_kit::maintenance::RetainedCleanup>> {
        let snapshot = source.wire();
        let Some(retention) = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.retention.as_ref()) else {
            return Ok(Vec::new());
        };
        culprit_model::OwnerVisitor::walk(retention, &mut |id| id == &source.engine().id())
            .map_err(|_| culprit_model::EngineRefusal::InvalidSource)?;
        Ok(culprit_postgres_knowledge::retention::diagnosis_holders(retention))
    }

    fn replica_lag_advice(&self) -> culprit_checks::replica_lag::NativeAdvice {
        culprit_checks::replica_lag::NativeAdvice {
            inspect_slot: Some(portable::advice_fragments::family::slot_inspection_sql),
            ..Default::default()
        }
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_postgres_knowledge::catalog_scan::archive::Archive::default())
    }

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        Some(&culprit_postgres_knowledge::timescale::jobs::JOBS_SECTION)
    }

    fn configuration_check<'s>(
        &self,
        source: crate::ResolvedSnapshot<'s>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        source.access().require_owner(culprit_postgres_knowledge::ID)?;
        let snapshot = source.wire();
        let observed =
            crate::analysis::checks::config::kit::Bound::from_snapshot(snapshot, snapshot.postgres_configuration())?
                .into_contribution();
        Ok(Some(Box::new(culprit_postgres_knowledge::checks::config::PostgresConfigDiagnosis::bind(observed))))
    }

    fn recognizes_public_setting(&self, scope: &str, name: &str) -> bool {
        culprit_postgres_knowledge::settings::recognizes_public_setting(scope, name)
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        Some(&culprit_postgres_portable::PROFILE)
    }

    fn scan_sources(&self) -> &'static culprit_protocol::scan_sources::ScanSources<&'static [&'static str]> {
        crate::source_id::bind_scan_sources!(culprit_postgres_knowledge::scan_sources::SCAN_SOURCES)
    }

    fn snapshot_opt_in_has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
        use crate::{SnapshotOptIn::*, facts::postgres};
        match opt_in {
            NativeFailures => {
                postgres::log_failures(snapshot).is_some() || postgres::timescale_jobs(snapshot).is_some()
            }
            RequestMemory | SessionMemory | PageWaitTargets | TaskSpace | MemoryFailures | SharedResources => false,
        }
    }

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        Some(culprit_postgres_knowledge::family::catalog::EDITOR_CATALOG)
    }

    fn operational_dashboard(
        &self,
        input: &OperationalDashboard<'_>,
    ) -> culprit_checks::views::dashboard::health::OperationalTiles {
        input.readings.replica_lag(
            &input.findings,
            Some(crate::source_id::DATABASE_STATS),
            culprit_model::reports::dashboard::TileStatus::Good,
            key!("view.dashboard.replication.none_postgres"),
        )
    }

    fn observe_request_waits(&self, observation: crate::telemetry::RequestWaitObservation<'_>) {
        use crate::telemetry::{DiagnosticSignal, PostgresDiagnosticSignal as Signal};
        let point = observation.point();
        observation.record(Signal::request(point).map(DiagnosticSignal::Postgres), []);
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        &culprit_postgres_knowledge::wait_policy::RULES
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        &culprit_postgres_knowledge::wait_policy::WAITS
    }

    fn connection_outcome_profile(
        &self,
        source: &str,
        counters: &culprit_model::native_counters::NativeCounterSet,
    ) -> Option<culprit_model::resources::ConnectionOutcomeProfile> {
        culprit_postgres_knowledge::connection_outcomes::profile(source, counters)
    }

    fn table_ddl_source(
        &self,
        table: &crate::TableStat,
        _primary_key: Option<&crate::IndexStat>,
    ) -> culprit_model::catalog::TableDdlSource {
        culprit_postgres_knowledge::timescale::table_ddl_source(table.kind.as_deref())
    }

    fn permits_drift_index(&self, target: Option<&crate::TableStat>, source: &crate::IndexStat) -> bool {
        culprit_postgres_knowledge::timescale::permits_drift_index(
            target.and_then(|table| table.kind.as_deref()),
            target.and_then(|table| table.storage.as_ref()?.hypertable.as_ref()),
            source.is_unique,
            &source.key_names(),
        )
    }

    fn owns_database_replication(&self) -> bool {
        true
    }

    fn permits_failure_history_target(&self, target: &culprit_protocol::CollectionTarget, _source: &str) -> bool {
        matches!(target, culprit_protocol::CollectionTarget::Shared(_))
    }

    fn claims_replication_view(&self, source: &str) -> bool {
        culprit_postgres_knowledge::replication::view_owner(source).is_some()
    }

    fn project_settings_format(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        observation: &culprit_protocol::settings::SettingObservation,
    ) -> Option<culprit_model::catalog::Setting> {
        (format == crate::telemetry::NativeSettingsFormat::PostgresSettings)
            .then(|| culprit_postgres_knowledge::settings::cohort::project(observation))
            .flatten()
    }

    fn settings_format_product_version(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        version: &str,
    ) -> Option<(&'static str, String)> {
        (format == crate::telemetry::NativeSettingsFormat::PostgresSettings).then(|| {
            Some((
                culprit_postgres_portable::PRIMARY_PRODUCT.id,
                culprit_postgres_knowledge::settings::normalize_version(version)?,
            ))
        })?
    }
}
