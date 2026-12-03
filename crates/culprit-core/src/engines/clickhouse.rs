//! ClickHouse describes logged executions and MergeTree parts. Conventional B-tree index advice does not apply.
use super::*;
use crate::dialect::NewIndex;

pub(super) mod portable;

pub(super) struct ClickHouse;

const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: "/* culprit */ SELECT c.database, c.table, if(t.engine = 'View', 'VIEW', 'BASE TABLE'), c.name, c.type FROM system.columns AS c INNER JOIN system.tables AS t ON (t.database,t.name)=(c.database,c.table) WHERE c.database=currentDatabase() ORDER BY c.table,c.position",
    databases: "/* culprit */ SELECT name FROM system.databases ORDER BY name",
    supplemental: None,
};

impl NativeEngineSpec for ClickHouse {
    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::SnapshotOptIn::*;

        match opt_in {
            SharedResources => &[],
            RequestMemory => &[],
            SessionMemory => &[],
            PageWaitTargets => &[],
            TaskSpace => &[],
            MemoryFailures => &[],
            NativeFailures => &[],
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

impl Dialect for ClickHouse {
    fn quote(&self, ident: &str) -> String {
        format!("`{}`", ident.replace('\\', "\\\\").replace('`', "\\`"))
    }
    fn create_index(&self, _: &NewIndex) -> Option<String> {
        None
    }
    fn drop_index(&self, schema: &str, table: &str, index: &str) -> String {
        format!("ALTER TABLE {} DROP INDEX {};", self.qualified(&[schema, table]), self.quote(index))
    }
    fn refresh_statistics(&self, _: &str) -> Option<String> {
        None
    }
    fn end_session(&self, session: &str) -> Option<String> {
        portable::validate_session_id(session).is_ok().then(|| {
            format!("KILL QUERY WHERE query_id = '{}' SYNC;", session.replace('\\', "\\\\").replace('\'', "\\'"))
        })
    }
}
