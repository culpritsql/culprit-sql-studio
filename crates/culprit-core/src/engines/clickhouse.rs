//! ClickHouse describes logged executions and MergeTree parts. Conventional B-tree index advice does not apply.
use super::*;
use crate::analysis::DeclaredScanCheck;
use culprit_clickhouse_knowledge::{health, reads};

pub(super) struct ClickHouse;

pub(crate) static COLUMNAR_HEALTH_CHECK: DeclaredScanCheck = DeclaredScanCheck {
    declaration: health::check::declaration,
    title: health::title,
    description: health::description,
    sources: health::check::SOURCES,
    observed: |snapshot| snapshot.clickhouse_observations().next().is_some(),
    bind: |origin, snapshot| Box::new(health::check::bind(origin, snapshot.clickhouse_observations().collect())),
};

const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: reads::EDITOR_COLUMNS_SQL,
    databases: reads::EDITOR_DATABASES_SQL,
    supplemental: None,
};

const ARCHIVE_PLACEHOLDERS: &[&str] = crate::source_id::archive_sources![
    reads::source_id::TABLES,
    reads::source_id::COLUMNS,
    reads::source_id::WORKLOAD,
];

impl NativeEngineSpec for ClickHouse {
    fn bind_scan_checks<'a>(
        &self,
        snapshot: &'a crate::SnapshotDraft,
        scan: &culprit_check_kit::Scan<'_>,
    ) -> Vec<Box<dyn culprit_check_kit::Check + 'a>> {
        vec![COLUMNAR_HEALTH_CHECK.for_scan(snapshot, scan)]
    }

    fn record_profile(&self) -> Option<&'static super::Profile> {
        Some(&culprit_clickhouse_portable::PROFILE)
    }

    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::SnapshotOptIn::*;

        match opt_in {
            SharedResources => reads::SNAPSHOT_OPT_IN_SATISFYING_SOURCES,
            RequestMemory => reads::SNAPSHOT_OPT_IN_SATISFYING_SOURCES,
            SessionMemory => reads::SNAPSHOT_OPT_IN_SATISFYING_SOURCES,
            PageWaitTargets => reads::SNAPSHOT_OPT_IN_SATISFYING_SOURCES,
            TaskSpace => reads::SNAPSHOT_OPT_IN_SATISFYING_SOURCES,
            MemoryFailures => reads::SNAPSHOT_OPT_IN_SATISFYING_SOURCES,
            NativeFailures => reads::SNAPSHOT_OPT_IN_SATISFYING_SOURCES,
        }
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
        MissingWaitEvidence::Unavailable { explanation: key!("core.engines.clickhouse.waits"), source: None }
    }

    fn modify_existing_index(&self, _change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        ExistingIndexAdvice::Refused(t!("core.engines.clickhouse.sort_key"))
    }

    fn table_ddl_captured_only(&self) -> Option<crate::i18n::Message> {
        Some(crate::message!("provider.clickhouse.ddl"))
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
