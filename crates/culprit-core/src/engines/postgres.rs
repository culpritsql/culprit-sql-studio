//! PostgreSQL, including the managed services (RDS, Aurora, Azure, Cloud SQL).

use super::{NativeEngineSpec, OperationalDashboard, key};
use crate::retained_synthesis::collected_evidence::catalogs;

use culprit_postgres_portable as portable;

pub(super) struct Postgres;

#[cfg(test)]
pub(crate) use culprit_postgres_knowledge::NON_CONFIG_SETTINGS;
pub(crate) use culprit_postgres_knowledge::analysis_policy::ANALYSIS_POLICY;

impl NativeEngineSpec for Postgres {
    fn source_vocabulary(&self) -> &dyn super::NativeSourceVocabulary {
        self
    }

    fn replication(&self) -> &dyn super::NativeReplication {
        self
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
        Some(self)
    }

    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_postgres_knowledge::sql_lint::CONTRIBUTION
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_postgres_knowledge::catalog_scan::archive::Archive::default())
    }

    fn session_census(&self) -> &dyn super::NativeCensus {
        &super::postgres_family::SessionCensus
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        Some(&culprit_postgres_portable::PROFILE)
    }

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        Some(culprit_postgres_knowledge::family::catalog::EDITOR_CATALOG)
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        &culprit_postgres_knowledge::wait_policy::RULES
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        &culprit_postgres_knowledge::wait_policy::WAITS
    }

    fn scan(&self) -> &dyn super::NativeScan {
        self
    }

    fn retained_settings(&self) -> &dyn super::NativeRetainedSettings {
        self
    }

    fn evidence(&self) -> &dyn super::NativeCheckEvidence {
        self
    }

    fn catalog(&self) -> &dyn super::NativeCatalogPolicy {
        self
    }

    fn checks(&self) -> &dyn super::NativeChecks {
        self
    }

    fn cleanup(&self) -> &dyn super::NativeCleanup {
        self
    }

    fn pressure(&self) -> &dyn super::NativePressure {
        self
    }

    fn statements(&self) -> &dyn super::NativeStatementCounters {
        self
    }

    fn incidents(&self) -> &dyn super::NativeIncidentReports {
        self
    }

    fn source_scope(&self) -> &dyn super::NativeSourceScope {
        self
    }

    fn sections(&self) -> &dyn super::NativeSections {
        self
    }

    fn requests(&self) -> &dyn super::NativeRequests {
        self
    }
}

impl super::NativeRequests for Postgres {
    fn observe_waits(&self, observation: crate::telemetry::RequestWaitObservation<'_>) {
        use crate::telemetry::{DiagnosticSignal, PostgresDiagnosticSignal as Signal};
        let point = observation.point();
        observation.record(Signal::request(point).map(DiagnosticSignal::Postgres), []);
    }
}

impl super::NativeSections for Postgres {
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

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        Some(&culprit_postgres_knowledge::timescale::jobs::JOBS_SECTION)
    }
}

impl super::NativeSourceScope for Postgres {
    fn permits_failure_history_target(&self, target: &culprit_protocol::CollectionTarget, _source: &str) -> bool {
        matches!(target, culprit_protocol::CollectionTarget::Shared(_))
    }
}

impl super::NativeIncidentReports for Postgres {
    fn job_context<'a>(
        &self,
        original: &'a crate::evidence::NativeProjection<'a>,
        out: &mut Option<
            Box<
                dyn crate::retained_synthesis::checks_synthesis::explanations::job_history::RetainedJobContext<'a> + 'a,
            >,
        >,
    ) {
        let Some(scheduler) = original.source().timescale_original() else { return };
        let rows = original
            .records()
            .iter()
            .enumerate()
            .filter_map(|(position, record)| Some((position, record.row().record.operational()?)));
        *out = Some(Box::new(PostgresTimescaleJobContext(scheduler.policy_catalog(original.is_read_complete(), rows))));
    }
}

impl super::NativeStatementCounters for Postgres {
    fn project_retained<'a>(
        &self,
        counters: &'a culprit_evidence::original_projection::statements::CounterRoster<
            'a,
            crate::telemetry::TelemetryRecord,
        >,
        originals: &[&'a crate::evidence::NativeProjection<'a>],
        out: &mut Option<(
            Option<crate::Workload>,
            Vec<culprit_model::derived_diagnosis::CollectedAnalysisLimitation>,
            bool,
            culprit_evidence::original_projection::finding::StatementEvidence,
        )>,
    ) -> culprit_model::Result<()> {
        use culprit_postgres_knowledge::synthesis::statement_counters::{CounterPoint, Population};
        fn guarded<'b>(
            roster: &'b culprit_evidence::original_projection::statements::CounterRoster<
                '_,
                crate::telemetry::TelemetryRecord,
            >,
        ) -> Option<CounterPoint<'b>> {
            CounterPoint::guarded(&roster.read().coverage().source, roster.qualified_acquisition()?, roster.rows())
        }
        let Some(point) = guarded(counters) else { return Ok(()) };
        let Some(selected) = counters.definitions::<crate::evidence::NativeRange>(originals)? else {
            return Ok(());
        };
        let Population { workload, limitations, partial, evidence } = point.project(
            selected.entries(),
            selected.earlier().and_then(guarded),
            || Ok(selected.open_baseline::<crate::evidence::NativeRange>()?.and_then(guarded)),
            |identity| counters.entry_id(identity),
        )?;
        let query_evidence = selected.bind(evidence)?;
        let workload = crate::WorkloadNative::default().join(workload)?;
        *out = Some((workload, limitations, partial, query_evidence));
        Ok(())
    }
}

impl super::NativePressure for Postgres {
    fn worker_pressure_words(&self) -> culprit_checks::worker_pressure::WordsPolicy {
        use culprit_postgres_knowledge::family::connection_limit_words as connections;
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
        culprit_postgres_knowledge::connection_outcomes::profile(source, counters)
    }
}

impl super::NativeCleanup for Postgres {
    fn check_evidence(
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

    fn explain_snapshot(
        &self,
        snapshot: &mut crate::SnapshotDraft,
        out: &mut Option<culprit_model::cleanup_report::CleanupReport>,
    ) {
        *out = crate::analysis::pipeline::postgres_cleanup::explain(snapshot);
    }

    fn verify_capture(
        &self,
        source: &crate::telemetry::CollectionDescription,
        native: &crate::telemetry::StateSnapshotDescription,
        rows: &mut dyn Iterator<Item = &crate::Observation>,
    ) -> culprit_model::Result<()> {
        if native.dataset == crate::telemetry::SnapshotDataset::Cleanup
            && source.partition == culprit_protocol::SourcePartition::Target
        {
            culprit_postgres_knowledge::synthesis::cleanup::verify_retained_holders(
                &source.target,
                &source.partition,
                native,
                rows.map(crate::Observation::retention_row),
            )
        } else {
            Err(culprit_model::error_detail::DeliveryProblem::Integrity.error())
        }
    }

    fn explains_source(
        &self,
        source: &crate::telemetry::CollectionDescription,
        native: &crate::telemetry::StateSnapshotDescription,
        _group_source: &str,
    ) -> bool {
        native.dataset == crate::telemetry::SnapshotDataset::Cleanup
            && source.partition == culprit_protocol::SourcePartition::Target
    }
}

impl super::NativeChecks for Postgres {
    fn configuration<'s>(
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

    fn invalid_index<'a>(
        &self,
        source: crate::ResolvedSnapshot<'a>,
        scans: &culprit_checks::indexes::filter_groups::PreparedScans<'a>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 'a>>> {
        crate::analysis::checks::postgres::invalid_index_check(source, scans)
    }
}

impl super::NativeCatalogPolicy for Postgres {
    fn partition_policy(&self) -> Option<culprit_check_kit::partition_tail::PartitionPolicy> {
        Some(culprit_check_kit::partition_tail::PartitionPolicy::TableBloat(
            culprit_postgres_knowledge::family::partition_bound::BOUNDS,
        ))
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
}
impl culprit_check_kit::evidence::requirements::EvidenceContribution<crate::SnapshotDraft> for Postgres {
    fn policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_postgres_knowledge::analysis_policy::EVIDENCE_POLICY
    }

    fn configuration_applicability_problem(&self, snapshot: &crate::SnapshotDraft) -> Option<String> {
        culprit_postgres_knowledge::settings::cohort::settings_problem(&snapshot.postgres_configuration()?)
    }
}

impl super::NativeCheckEvidence for Postgres {
    fn refinement_inputs(&self, snapshot: &crate::SnapshotDraft) -> culprit_checks::refine::RefinementInputs {
        let retention_slots = snapshot
            .pressure
            .as_ref()
            .and_then(|pressure| pressure.native.retention.as_ref())
            .map(culprit_postgres_knowledge::retention::RetentionSnapshot::unique_slot_proofs)
            .unwrap_or_default();
        culprit_checks::refine::RefinementInputs { retention_slots, ..Default::default() }
    }
}

impl super::NativeRetainedSettings for Postgres {
    fn prepare(
        &self,
        metadata: &crate::telemetry::NativeSettingsContext,
        captured: &culprit_evidence::original_projection::settings::recorded::RecordedSettings<
            '_,
            crate::telemetry::TelemetryRecord,
        >,
        database: Option<&culprit_model::DatabaseIdentity>,
    ) -> culprit_model::Result<crate::PreparedSettings> {
        if metadata.format != crate::telemetry::NativeSettingsFormat::PostgresSettings {
            return Ok(crate::PreparedSettings::plain(captured));
        }
        let (recorded, read) = culprit_postgres_knowledge::settings::cohort::PostgresSettingsRead::prepare_retained(
            metadata.version.clone(),
            captured.rows().cloned().collect(),
            captured.is_complete(),
            captured.acquisition().clone(),
            database,
        )
        .ok_or_else(|| culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()))?;
        Ok(crate::PreparedSettings { recorded, native: Some(read.into()) })
    }

    fn catalog_advice(
        &self,
        context: &crate::telemetry::NativeSettingsContext,
        value: &culprit_protocol::settings::SettingObservation,
        database_writable: Option<bool>,
    ) -> Result<Option<culprit_model::catalog::Setting>, culprit_model::derived_diagnosis::DerivedContextIssue> {
        if context.format != crate::telemetry::NativeSettingsFormat::PostgresSettings {
            return Err(culprit_model::derived_diagnosis::DerivedContextIssue::PartialCatalog);
        }
        culprit_postgres_knowledge::settings::cohort::catalog_advice_setting(value, database_writable)
            .map_err(|_| culprit_model::derived_diagnosis::DerivedContextIssue::PartialCatalog)
    }
}

impl super::NativeScan for Postgres {
    fn sources(&self) -> &'static culprit_protocol::scan_sources::ScanSources<&'static [&'static str]> {
        crate::source_id::bind_scan_sources!(culprit_postgres_knowledge::scan_sources::SCAN_SOURCES)
    }

    fn has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
        use crate::{SnapshotOptIn::*, facts::postgres};
        match opt_in {
            NativeFailures => {
                postgres::log_failures(snapshot).is_some() || postgres::timescale_jobs(snapshot).is_some()
            }
            RequestMemory | SessionMemory | PageWaitTargets | TaskSpace | MemoryFailures | SharedResources => false,
        }
    }
}
impl super::NativeSourceVocabulary for Postgres {
    fn declares_native_source(&self, source: &str) -> bool {
        culprit_postgres_knowledge::retention::declares_source(source)
            || culprit_postgres_knowledge::replication::declares_source(source)
    }

    fn public_evidence_issues(&self, source: &str) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
        culprit_postgres_knowledge::redact::public_evidence_issues(source)
    }

    fn recognizes_public_setting(&self, scope: &str, name: &str) -> bool {
        culprit_postgres_knowledge::settings::recognizes_public_setting(scope, name)
    }

    fn replica_statuses(&self, role: culprit_model::resources::ReplicaRole) -> culprit_model::redact::ReplicaStatuses {
        culprit_postgres_knowledge::redact::replica_statuses(role)
    }

    fn declares_replication_counter(&self, key: &str, native_name: &str) -> bool {
        culprit_postgres_knowledge::replication::declares_counter(key, native_name)
    }
}

impl super::NativeReplication for Postgres {
    fn claims_view(&self, source: &str) -> bool {
        culprit_postgres_knowledge::replication::view_owner(source).is_some()
    }

    fn owns_database_source(&self) -> bool {
        true
    }

    fn channel(&self) -> Option<&'static culprit_check_kit::replication::ChannelTrend> {
        Some(&culprit_postgres_knowledge::replication::CHANNEL_TREND)
    }

    fn lag_advice(&self) -> culprit_checks::replica_lag::NativeAdvice {
        culprit_checks::replica_lag::NativeAdvice {
            inspect_slot: Some(portable::advice_fragments::family::slot_inspection_sql),
            ..Default::default()
        }
    }

    fn conditions(
        &self,
        row: &crate::telemetry::ReplicationObservation,
    ) -> Vec<culprit_model::replication::ReplicationCondition> {
        super::postgres_family::replication_conditions(row)
    }

    fn describe<'a>(&self, row: &'a crate::telemetry::ReplicationObservation) -> Option<super::ReplicationDetails<'a>> {
        super::postgres_family::describe_replication(row)
    }
}

impl super::NativeSettings for Postgres {
    fn project(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        observation: &culprit_protocol::settings::SettingObservation,
    ) -> Option<culprit_model::catalog::Setting> {
        (format == crate::telemetry::NativeSettingsFormat::PostgresSettings)
            .then(|| culprit_postgres_knowledge::settings::cohort::project(observation))
            .flatten()
    }

    fn product_version(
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

struct PostgresTimescaleJobContext<'a>(culprit_postgres_knowledge::synthesis::timescale::TimescalePolicyCatalog<'a>);

impl<'a> crate::retained_synthesis::checks_synthesis::explanations::job_history::RetainedJobContext<'a>
    for PostgresTimescaleJobContext<'a>
{
    fn annotate(
        &self,
        original: &'a crate::evidence::NativeProjection<'a>,
        position: usize,
        answer: &mut crate::retained_synthesis::checks_synthesis::explanations::Explanation,
    ) -> culprit_model::Result<()> {
        let point = crate::retained_synthesis::checks_synthesis::explanations::operational_point(original, position)?;
        self.0.annotate_failed_run(point, answer, |index| original.reference(index))
    }
}

impl catalogs::CatalogProjection for culprit_postgres_knowledge::catalog_scan::archive::Archive {
    fn project(
        &mut self,
        catalog: &mut catalogs::CatalogContext,
        native: &crate::telemetry::StateSnapshotDescription,
        input: u16,
        original: &crate::evidence::NativeProjection<'_>,
    ) -> culprit_model::Result<()> {
        let projected = self.project_dataset(
            &native.dataset,
            catalogs::bindings::counter_sets(original),
            catalogs::bindings::catalog_points(original),
            catalogs::bindings::catalog_definitions(original),
        );
        catalog.bind_projection(native.dataset, input, projected)
    }

    fn finish(self: Box<Self>, catalog: &mut catalogs::CatalogContext) {
        catalog.finish_constraint_issues();
    }
}

#[cfg(test)]
mod tests {
    use super::{ANALYSIS_POLICY, NON_CONFIG_SETTINGS};

    #[test]
    fn analysis_policy_uses_knowledge_non_config_settings() {
        assert_eq!(ANALYSIS_POLICY.non_config_settings, NON_CONFIG_SETTINGS);
    }
}
