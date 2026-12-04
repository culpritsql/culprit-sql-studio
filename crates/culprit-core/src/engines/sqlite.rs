//! SQLite: a file the application opens itself, which Culprit opens read-only. No server to hold sessions, waits or
//! deadlocks; EXPLAIN QUERY PLAN has the access path only; a query log is one period, with none to compare.

use super::*;

#[cfg(feature = "telemetry")]
use culprit_sqlite_portable as portable;

pub(super) struct Sqlite;

const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns:
        "/* culprit */ SELECT 'main', m.name, CASE m.type WHEN 'view' THEN 'VIEW' ELSE 'BASE TABLE' END, p.name, p.type
               FROM main.sqlite_schema m
               JOIN pragma_table_list t ON t.schema = 'main' AND t.name = m.name AND t.type <> 'shadow'
               JOIN pragma_table_xinfo(CASE WHEN t.type = 'virtual' THEN NULL ELSE m.name END) p
              WHERE m.type IN ('table', 'view') AND m.name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND p.hidden <> 1
              ORDER BY m.name, p.cid",
    databases: "/* culprit */ SELECT name FROM pragma_database_list ORDER BY seq",
    supplemental: Some(SupplementalCatalogQueries {
        list_tables: "/* culprit */ SELECT name FROM pragma_table_list WHERE schema = 'main' AND type = 'virtual' ORDER BY name",
        columns_for: virtual_columns,
    }),
};

fn virtual_columns(name: &str) -> String {
    let quoted = format!("'{}'", name.replace('\'', "''"));
    format!(
        "/* culprit */ SELECT 'main', {quoted}, 'BASE TABLE', name, type FROM pragma_table_xinfo({quoted}) WHERE hidden <> 1 ORDER BY cid"
    )
}

#[cfg(feature = "telemetry")]
const ARCHIVE_PLACEHOLDERS: &[&str] = &{
    const SOURCES: &[crate::Source] = culprit_sqlite_knowledge::reads::SOURCES;
    const OWNED_COUNT: usize = SOURCES.len() - 1;
    let mut owned = [""; OWNED_COUNT];
    let mut next = 0;
    let mut index = 0;
    while index < SOURCES.len() {
        let name = SOURCES[index].name;
        // The framework supplies query logs.
        if !same_source_name(name.as_bytes(), culprit_sqlite_knowledge::reads::QUERY_LOG.as_bytes()) {
            owned[next] = name;
            next += 1;
        }
        index += 1;
    }
    assert!(next == OWNED_COUNT);
    crate::source_id::ordered_archive_sources::<{ OWNED_COUNT + crate::source_id::ARCHIVE_FRAMEWORK_SOURCES.len() }>(
        &owned,
    )
};

#[cfg(feature = "telemetry")]
const fn same_source_name(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

impl NativeEngineSpec for Sqlite {
    #[cfg(feature = "telemetry")]
    fn configuration_cases<'s>(
        &self,
        snapshot: &'s crate::SnapshotDraft,
        _access: crate::EngineAccess,
        _plans: crate::CheckPlans<'_>,
    ) -> Vec<crate::analysis::ConfigCase<'s>> {
        use crate::analysis::checks::{
            config::ConfigCase,
            sqlite::config::{decide, render},
        };
        decide(snapshot)
            .into_iter()
            .map(|case| ConfigCase::new(move |snapshot, access| render(snapshot, case, access)))
            .collect()
    }

    fn record_profile(&self) -> Option<&'static super::Profile> {
        Some(&culprit_sqlite_portable::PROFILE)
    }

    #[cfg(feature = "telemetry")]
    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::{SnapshotOptIn::*, source_id};

        match opt_in {
            SharedResources => &[source_id::SHARED_RESOURCE_DETAILS],
            RequestMemory => &[source_id::CURRENT_REQUEST_MEMORY],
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
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Good,
            empty_message: key!("view.dashboard.replication.none_sqlite"),
        }
    }

    #[cfg(feature = "telemetry")]
    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::Unavailable { explanation: key!("view.dashboard.waits.sqlite"), source: None }
    }

    #[cfg(feature = "telemetry")]
    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        if !change.index.is_disabled {
            return change.separate_index(|| {
                t!("common.widen_index.no_include", engine = portable::PROFILE.server_policy(change.server()).name())
            });
        }
        change.restore(
            Some(format!("REINDEX {};", change.qualified_name(portable::PROFILE.dialect()))),
            t!("common.bring_back.sqlite", index = &change.index.name),
        )
    }

    #[cfg(feature = "telemetry")]
    fn compare_engine_observations(&self, previous: &crate::SnapshotDraft, current: &mut crate::SnapshotDraft) {
        let previous_wal = crate::facts::sqlite::file_health(previous).and_then(|p| p.wal_bytes);
        if let Some(sqlite) = crate::facts::sqlite::file_health_mut(current) {
            sqlite.before = previous_wal.map(|count| crate::operations::CounterReading {
                at: previous.taken_at.clone(),
                count,
                reference: Some(crate::ScanReference::of(previous)),
            });
        }
    }

    #[cfg(feature = "telemetry")]
    fn snapshot_baseline_reference<'a>(
        &self,
        snapshot: &'a crate::SnapshotDraft,
    ) -> Option<&'a crate::operations::CounterReading> {
        crate::facts::sqlite::file_health(snapshot).and_then(|s| s.before.as_ref())
    }

    #[cfg(feature = "telemetry")]
    fn table_ddl_skips_undefined_secondary_indexes(&self) -> bool {
        true
    }
}
