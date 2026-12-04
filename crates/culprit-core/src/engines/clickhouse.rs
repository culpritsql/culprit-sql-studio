//! ClickHouse describes logged executions and MergeTree parts. Conventional B-tree index advice does not apply.
use super::*;
use culprit_clickhouse_knowledge::reads;

pub(super) struct ClickHouse;

const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: reads::EDITOR_COLUMNS_SQL,
    databases: reads::EDITOR_DATABASES_SQL,
    supplemental: None,
};

#[cfg(feature = "telemetry")]
const ARCHIVE_PLACEHOLDERS: &[&str] = crate::source_id::archive_sources![
    reads::source_id::TABLES,
    reads::source_id::COLUMNS,
    reads::source_id::WORKLOAD,
];

impl NativeEngineSpec for ClickHouse {
    fn record_profile(&self) -> Option<&'static super::Profile> {
        Some(&culprit_clickhouse_portable::PROFILE)
    }

    #[cfg(feature = "telemetry")]
    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
    #[cfg(feature = "telemetry")]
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

    #[cfg(feature = "telemetry")]
    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ClickHouseSystemTables
    }

    #[cfg(feature = "telemetry")]
    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::Unavailable { explanation: key!("core.engines.clickhouse.waits"), source: None }
    }

    #[cfg(feature = "telemetry")]
    fn modify_existing_index(&self, _change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        ExistingIndexAdvice::Refused(t!("core.engines.clickhouse.sort_key"))
    }

    #[cfg(feature = "telemetry")]
    fn table_ddl_captured_only(&self) -> Option<crate::i18n::Message> {
        Some(crate::message!("provider.clickhouse.ddl"))
    }
}
