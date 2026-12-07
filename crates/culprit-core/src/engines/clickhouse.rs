//! ClickHouse describes logged executions and MergeTree parts. Conventional B-tree index advice does not apply.
use super::{
    EditorCatalogQueries, ExistingIndexAdvice, ExistingIndexChange, MissingWaitEvidence, NativeEngineSpec, Profile,
};
use crate::analysis::DeclaredScanCheck;
use crate::facts::clickhouse::{retained::Projection, validation};
use crate::retained_synthesis::collected_evidence::native_operations::CaptureRegistration;
use culprit_clickhouse_knowledge::{guidance, health, reads};

pub(super) struct ClickHouse;

const ARCHIVE_PLACEHOLDERS: &[&str] = &crate::source_id::ordered_archive_sources::<
    { reads::ARCHIVE_PLACEHOLDER_SOURCES.len() + crate::source_id::ARCHIVE_FRAMEWORK_SOURCES.len() },
>(reads::ARCHIVE_PLACEHOLDER_SOURCES);

pub(crate) static COLUMNAR_HEALTH_CHECK: DeclaredScanCheck = DeclaredScanCheck {
    declaration: health::check::declaration,
    title: health::title,
    description: health::description,
    sources: health::check::SOURCES,
    observed: |snapshot| snapshot.clickhouse_observations().next().is_some(),
    bind: |origin, snapshot| Box::new(health::check::bind(origin, snapshot.clickhouse_observations().collect())),
};

pub(crate) const CLICKHOUSE_OPERATIONAL_READ: CaptureRegistration = CaptureRegistration {
    claims: health::original::owns_operational_meaning,
    projection: Some(&Projection),
    catalog: None,
    catalog_section: None,
    setting: None,
    check_description: validation::check_header,
    check_record: validation::check_record,
    plain_records: false,
};

const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: reads::EDITOR_COLUMNS_SQL,
    databases: reads::EDITOR_DATABASES_SQL,
    supplemental: None,
};

static SQL_LINT_CONTRIBUTION: culprit_checks::sql_lint::SqlLintContribution =
    culprit_checks::sql_lint::SqlLintContribution {
        volatile_default_functions: &["RAND", "UUID"],
        ..culprit_checks::sql_lint::SqlLintContribution::EMPTY
    };

pub(crate) static ANALYSIS_POLICY: culprit_check_kit::engine_policy::EngineAnalysisPolicy =
    culprit_check_kit::engine_policy::EngineAnalysisPolicy {
        id: &culprit_clickhouse_portable::ID,
        plan: &culprit_check_kit::engine_policy::PlanAnalysisPolicy::DEFAULT,
        brief_rules: &culprit_clickhouse_portable::BRIEF_RULES,
        non_config_settings: &[],
        short_plan_rule_labels: &[],
        connection_detail_signals: &[],
    };

impl NativeEngineSpec for ClickHouse {
    fn sql_lint_contribution(&self) -> &'static culprit_checks::sql_lint::SqlLintContribution {
        &SQL_LINT_CONTRIBUTION
    }

    fn bind_scan_checks<'a>(
        &self,
        snapshot: &'a crate::SnapshotDraft,
    ) -> crate::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        Ok(vec![COLUMNAR_HEALTH_CHECK.for_snapshot(snapshot)?])
    }

    fn record_profile(&self) -> Option<&'static super::Profile> {
        Some(&culprit_clickhouse_portable::PROFILE)
    }

    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
    fn snapshot_opt_in_sources(&self, _: crate::SnapshotOptIn) -> &'static [&'static str] {
        reads::SNAPSHOT_OPT_IN_SATISFYING_SOURCES
    }

    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        Some(EDITOR_CATALOG)
    }

    fn native_operational_tiles(
        &self,
        report: &crate::Report,
        profile: &Profile,
    ) -> Option<(crate::Tile, crate::Tile)> {
        use crate::analysis::views::dashboard::{family_in, worst_finding};
        use crate::{DashboardSignalSlot, TileKey};

        let snapshot = &report.snapshot;
        let finding = worst_finding(report, DashboardSignalSlot::ColumnarHealth)
            .map(|finding| (finding.severity, finding.title.as_str()));
        let (health, replication) = health::operational_dashboard(
            snapshot.clickhouse_observations(),
            &snapshot.sources,
            finding,
            family_in(&snapshot.server, profile),
        );
        Some((tile(TileKey::Health, health), tile(TileKey::Replication, replication)))
    }

    fn terminal_history_wording(&self) -> Option<culprit_model::workload::TerminalHistoryWording> {
        Some(reads::TERMINAL_HISTORY_WORDING)
    }

    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::Unavailable { explanation: guidance::MISSING_WAIT_EVIDENCE, source: None }
    }

    fn modify_existing_index(&self, _change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        ExistingIndexAdvice::Refused(crate::i18n::t(guidance::EXISTING_INDEX_ADVICE, &[]))
    }

    fn table_ddl_captured_only(&self) -> Option<crate::i18n::Message> {
        Some(crate::i18n::Message::catalog(guidance::CAPTURED_DDL, &[]))
    }
}

fn tile(key: crate::TileKey, contribution: health::DashboardTile) -> crate::Tile {
    use crate::TileStatus;
    let status = match contribution.status {
        health::DashboardStatus::Bad => TileStatus::Bad,
        health::DashboardStatus::Watch => TileStatus::Watch,
        health::DashboardStatus::Info => TileStatus::Info,
        health::DashboardStatus::Unavailable => TileStatus::Unavailable,
    };
    let mut tile = crate::Tile::new(key, status, contribution.headline);
    tile.detail = contribution.detail;
    tile
}
