//! ClickHouse describes logged executions and MergeTree parts. Conventional B-tree index advice does not apply.
use super::{NativeEngineSpec, OperationalDashboard};
use crate::facts::clickhouse::{retained::Projection, validation};
use crate::retained_synthesis::collected_evidence::native_operations::{CaptureRegistration, ReadProjection};
use crate::{
    facts::EngineFact,
    retained_synthesis::collected_evidence::own::{Host, SavedCaptures},
};
use culprit_checks::views::dashboard::health::OperationalTiles;
use culprit_clickhouse_knowledge::{guidance, health, reads};

pub(super) struct ClickHouse;

pub(crate) const CLICKHOUSE_OPERATIONAL_READ: CaptureRegistration = CaptureRegistration {
    claims: health::original::owns_operational_meaning,
    meaning: ReadProjection::Operational(&Projection),
    check_description: validation::check_header,
    check_record: validation::check_record,
    plain_records: false,
};

pub(crate) use culprit_clickhouse_knowledge::analysis_policy::ANALYSIS_POLICY;

impl super::NativeSourceVocabulary for ClickHouse {}

impl NativeEngineSpec for ClickHouse {
    super::provide_policies! {
        catalog: NativeCatalogPolicy,
        diagnostic_inputs: NativeDiagnosticInputs,
        evidence: NativeCheckEvidence,
        scan: NativeScan,
        sections: NativeSections,
        source_vocabulary: NativeSourceVocabulary,
    }

    super::decline_policies! {
        cached_plans: NativeCachedPlans,
        checks: NativeChecks,
        cleanup: NativeCleanup,
        commit_pipeline: NativeCommitPipeline,
        digest: NativeDigest,
        history: NativeHistory,
        incidents: NativeIncidentReports,
        operational: NativeOperationalReports,
        pressure: NativePressure,
        publication: NativeOperationalPublication,
        query_history: NativeQueryHistory,
        replication: NativeReplication,
        requests: NativeRequests,
        retained_settings: NativeRetainedSettings,
        samples: NativeSamples,
        session_census: NativeCensus,
        snapshot_redaction: NativeSnapshotRedaction,
        source_scope: NativeSourceScope,
        statements: NativeStatementCounters,
    }

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        Some(culprit_clickhouse_knowledge::reads::EDITOR_CATALOG)
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        Some(&culprit_clickhouse_portable::PROFILE)
    }

    fn saved_captures(&self) -> &'static dyn SavedCaptures {
        const CAPTURES: &Host<culprit_clickhouse_knowledge::evidence::ClickhouseFact> = &Host {
            fact: |fact| if let EngineFact::Clickhouse(own) = fact { Some(own) } else { None },
            dataset: |_| None,
        };
        CAPTURES
    }

    fn retained_catalog(&self) -> Box<dyn crate::retained_synthesis::collected_evidence::catalogs::CatalogProjection> {
        Box::new(crate::retained_synthesis::collected_evidence::catalogs::SettingsOnly)
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
        None
    }

    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_clickhouse_knowledge::sql_lint::CONTRIBUTION
    }

    fn history_wording(&self) -> Option<culprit_model::workload::HistoryWording> {
        Some(reads::HISTORY_WORDING)
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        &culprit_clickhouse_knowledge::wait_policy::RULES
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        &culprit_clickhouse_knowledge::wait_policy::WAITS
    }
}

impl super::NativeSections for ClickHouse {
    fn operational_dashboard(&self, input: &OperationalDashboard<'_>) -> OperationalTiles {
        use culprit_checks::views::dashboard::family_in;
        use culprit_model::finding::DashboardSignalSlot;

        let snapshot = input.source.wire();
        let finding = input.findings.headline(DashboardSignalSlot::ColumnarHealth);
        let (health, replication) = health::operational_dashboard(
            snapshot.clickhouse_observations(),
            &snapshot.sources,
            finding,
            family_in(&snapshot.server, input.source.engine().spec()),
        );
        OperationalTiles::new(health, replication)
    }
}

impl super::NativeCatalogPolicy for ClickHouse {
    fn table_ddl_source(
        &self,
        _table: &crate::TableStat,
        _primary_key: Option<&crate::IndexStat>,
    ) -> culprit_model::catalog::TableDdlSource {
        guidance::table_ddl_source()
    }
}
impl culprit_check_kit::evidence::requirements::EvidenceContribution<crate::SnapshotDraft> for ClickHouse {
    fn policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_clickhouse_knowledge::analysis_policy::EVIDENCE_POLICY
    }
}

impl super::NativeCheckEvidence for ClickHouse {}

impl super::NativeScan for ClickHouse {
    fn sources(&self) -> &'static culprit_protocol::scan_sources::ScanSources {
        &reads::SCAN_SOURCES
    }
}
impl super::NativeDiagnosticInputs for ClickHouse {
    fn reserves_source(&self, source: &str) -> bool {
        culprit_clickhouse_knowledge::evidence::OperationalSource::from_name(source).is_some()
    }

    fn replay(
        &self,
        condition: &crate::telemetry::DiagnosticOriginalCondition,
        scope: &crate::telemetry::DiagnosticScope,
    ) -> super::QualifiedDiagnosticInput {
        use crate::telemetry::{DiagnosticOriginalCondition, DiagnosticSourceKind};
        let DiagnosticOriginalCondition::ClickHouse(native) = condition else {
            return Err(culprit_protocol::DiagnosticInputIneligibility::UnsupportedSource);
        };
        native
            .fits_scope(&scope.target, &scope.partition, &scope.source, scope.measurement_scope)
            .then_some((DiagnosticSourceKind::ClickHouseOperational, scope.measurement_scope))
            .ok_or(culprit_protocol::DiagnosticInputIneligibility::InvalidSource)
    }

    fn snapshot(&self, source: &crate::telemetry::CollectionDescription) -> Option<super::QualifiedDiagnosticInput> {
        use crate::telemetry::{DiagnosticSourceKind, SnapshotDataset, SourceObservation};
        let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &source.observation else {
            return None;
        };
        if snapshot.dataset != SnapshotDataset::Operational || !self.reserves_source(&source.source) {
            return None;
        }
        let measurement = health::original::diagnostic_measurement(&source.target, &source.partition, &source.source);
        Some(
            measurement
                .map(|scope| (DiagnosticSourceKind::ClickHouseOperational, scope))
                .ok_or(culprit_protocol::DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable),
        )
    }
}
