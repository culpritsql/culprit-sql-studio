//! ClickHouse describes logged executions and MergeTree parts. Conventional B-tree index advice does not apply.
use super::{NativeEngineSpec, OperationalDashboard};
use crate::facts::clickhouse::{retained::Projection, validation};
use crate::retained_synthesis::collected_evidence::native_operations::{CaptureRegistration, ReadProjection};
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

impl NativeEngineSpec for ClickHouse {
    fn evidence_policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_clickhouse_knowledge::analysis_policy::EVIDENCE_POLICY
    }
    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_clickhouse_knowledge::sql_lint::CONTRIBUTION
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        Some(&culprit_clickhouse_portable::PROFILE)
    }

    fn scan_sources(&self) -> &'static culprit_protocol::scan_sources::ScanSources<&'static [&'static str]> {
        crate::source_id::bind_scan_sources!(reads::SCAN_SOURCES)
    }

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        Some(culprit_clickhouse_knowledge::reads::EDITOR_CATALOG)
    }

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

    fn terminal_history_wording(&self) -> Option<culprit_model::workload::TerminalHistoryWording> {
        Some(reads::TERMINAL_HISTORY_WORDING)
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        &culprit_clickhouse_knowledge::wait_policy::RULES
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        &culprit_clickhouse_knowledge::wait_policy::WAITS
    }

    fn table_ddl_source(
        &self,
        _table: &crate::TableStat,
        _primary_key: Option<&crate::IndexStat>,
    ) -> culprit_model::catalog::TableDdlSource {
        guidance::table_ddl_source()
    }

    fn qualifies_operational_diagnostic_source(
        &self,
        target: &culprit_protocol::CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
        source: &str,
    ) -> Option<std::result::Result<(), culprit_protocol::DiagnosticInputIneligibility>> {
        health::original::owns_operational_source(&target.engine(), source).then(|| {
            health::original::qualifies_diagnostic_target(target, partition, source)
                .then_some(())
                .ok_or(culprit_protocol::DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable)
        })
    }
}
