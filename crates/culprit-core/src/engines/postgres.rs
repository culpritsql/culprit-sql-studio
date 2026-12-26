//! PostgreSQL, including the managed services (RDS, Aurora, Azure, Cloud SQL).

use super::NativeEngineSpec;
use crate::retained_synthesis::collected_evidence::catalogs;

pub(super) struct Postgres;

impl NativeEngineSpec for Postgres {
    super::provide_policies! {
        catalog: NativeCatalogPolicy,
        checks: NativeChecks,
        cleanup: NativeCleanup,
        evidence: NativeCheckEvidence,
        incidents: NativeIncidentReports,
        requests: NativeRequests,
        retained_settings: NativeRetainedSettings,
        scan: NativeScan,
    }

    super::decline_policies! {
        cached_plans: NativeCachedPlans,
        commit_pipeline: NativeCommitPipeline,
        diagnostic_inputs: NativeDiagnosticInputs,
        digest: NativeDigest,
        history: NativeHistory,
        operational: NativeOperationalReports,
        pressure: NativePressure,
        publication: NativeOperationalPublication,
        query_history: NativeQueryHistory,
        samples: NativeSamples,
        sections: NativeSections,
        snapshot_redaction: NativeSnapshotRedaction,
        source_scope: NativeSourceScope,
        statements: NativeStatementCounters,
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_postgres_knowledge::catalog_scan::archive::Archive::default())
    }

    fn session_census(&self) -> &dyn super::NativeCensus {
        &super::postgres_family::SessionCensus
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
        Some(self)
    }
}

impl super::NativeRequests for Postgres {
    fn observe_waits(&self, observation: crate::telemetry::RequestWaitObservation<'_>) {
        use crate::telemetry::{DiagnosticSignal, PostgresDiagnosticSignal as Signal};
        let point = observation.point();
        observation.record(Signal::request(point).map(DiagnosticSignal::own), []);
    }
}

impl super::NativeIncidentReports for Postgres {
    fn job_context<'a>(
        &self,
        original: &'a crate::evidence::NativeProjection<'a>,
    ) -> Option<Box<dyn crate::RetainedJobContext<'a> + 'a>> {
        let scheduler = original.source().timescale_original()?;
        let rows = original
            .records()
            .iter()
            .enumerate()
            .filter_map(|(position, record)| Some((position, record.row().record.operational()?)));
        Some(Box::new(PostgresTimescaleJobContext(scheduler.policy_catalog(original.is_read_complete(), rows))))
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
    ) -> Option<culprit_model::cleanup_report::CleanupReport> {
        crate::analysis::pipeline::postgres_cleanup::explain(snapshot)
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
                rows.map(culprit_postgres_knowledge::retention::cleanup::RetentionRow::retention_row),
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
            target.and_then(crate::TableStat::hypertable),
            source.is_unique,
            &source.key_names(),
        )
    }
}
impl super::NativeCheckEvidence for Postgres {
    fn configuration_applicability_problem(
        &self,
        snapshot: &crate::SnapshotDraft,
    ) -> Option<culprit_model::LocalizedText> {
        culprit_postgres_knowledge::settings::settings_problem(&snapshot.postgres_configuration()?, &snapshot.sources)
    }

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

impl<'a> crate::RetainedJobContext<'a> for PostgresTimescaleJobContext<'a> {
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
    fn scope(&self) -> culprit_protocol::synthesis_catalog::CatalogPolicy {
        culprit_postgres_knowledge::catalog_scan::archive::POLICY
    }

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
