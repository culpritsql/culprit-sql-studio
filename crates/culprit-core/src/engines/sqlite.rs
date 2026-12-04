//! SQLite: a file the application opens itself, which Culprit opens read-only. No server to hold sessions, waits or
//! deadlocks; EXPLAIN QUERY PLAN has the access path only; a query log is one period, with none to compare.

use super::*;
use crate::dialect::{IndexKeys, NewIndex, unique};

pub(super) mod portable;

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

impl NativeEngineSpec for Sqlite {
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
                t!("common.widen_index.no_include", engine = portable::PROFILE.server_policy(change.server).name())
            });
        }
        change.restore(
            Some(format!("REINDEX {};", change.qualified_name(self))),
            t!("common.bring_back.sqlite", index = &change.index.name),
        )
    }

    #[cfg(feature = "telemetry")]
    fn compare_engine_observations(&self, previous: &crate::Snapshot, current: &mut crate::Snapshot) {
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
        snapshot: &'a crate::Snapshot,
    ) -> Option<&'a crate::operations::CounterReading> {
        crate::facts::sqlite::file_health(snapshot).and_then(|s| s.before.as_ref())
    }

    #[cfg(feature = "telemetry")]
    fn table_ddl_skips_undefined_secondary_indexes(&self) -> bool {
        true
    }
}

impl Dialect for Sqlite {
    fn quote(&self, ident: &str) -> String {
        format!("\"{}\"", ident.replace('"', "\"\""))
    }

    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        // No INCLUDE and no online build: SQLite builds an index under the database's write lock, so writers wait.
        // A SQLite index lives in its table's schema, which is written before the index name.
        let qualified =
            crate::dialect::identifier_token_end_for_grammar(&portable::GRAMMAR, index.target).and_then(|at| {
                let leaf = index.target[at..].trim_start().strip_prefix('.')?.trim_start();
                Some((index.target[..at].trim_end(), leaf))
            });
        let (name, target) = match qualified {
            Some((schema, leaf)) => (format!("{schema}.{}", self.quote(index.name)), leaf),
            None => {
                if let IndexKeys::Statement { table_schema, .. } = key_source
                    && !table_schema.eq_ignore_ascii_case("main")
                {
                    return None;
                }
                (self.quote(index.name), index.target)
            }
        };
        let mut sql = format!(
            "CREATE {}INDEX IF NOT EXISTS {}\n    ON {} ({})",
            unique(index),
            name,
            target,
            key_source.render(self, index, false)
        );
        if let Some(filter) = index.filter {
            sql.push_str(&format!("\n    WHERE {filter}"));
        }
        sql.push_str(";\n-- SQLite builds an index under the database's write lock: writers wait until it finishes.");
        Some(sql)
    }

    fn drop_index(&self, schema: &str, _table: &str, index: &str) -> String {
        format!("DROP INDEX IF EXISTS {};", self.qualified(&[schema, index]))
    }

    fn refresh_statistics(&self, target: &str) -> Option<String> {
        Some(format!("ANALYZE {target};"))
    }

    fn end_session(&self, _session: &str) -> Option<String> {
        None
    }
}
