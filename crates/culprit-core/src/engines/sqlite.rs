//! SQLite: a file the application opens itself, which Culprit opens read-only. No server to hold sessions, waits or
//! deadlocks; EXPLAIN QUERY PLAN has the access path only; a query log is one period, with none to compare.

use super::*;

use crate::analysis::DeclaredScanCheck;
use crate::facts::sqlite::selected;
use crate::retained_synthesis::collected_evidence::native_operations::CaptureRegistration;
use culprit_sqlite_knowledge::{checks, guidance};
use culprit_sqlite_portable as portable;

pub(super) struct Sqlite;

pub(crate) static WAL_CHECK: DeclaredScanCheck = DeclaredScanCheck {
    declaration: checks::wal_declaration,
    title: checks::wal_title,
    description: checks::wal_description,
    sources: checks::WAL_EVIDENCE_SOURCES,
    observed: |snapshot| crate::facts::sqlite::file_health(snapshot).is_some_and(|sample| sample.wal_bytes.is_some()),
    bind: |origin, snapshot| Box::new(checks::bind_wal(origin, crate::facts::sqlite::file_health(snapshot))),
};

pub(crate) static LOGGED_ERRORS_CHECK: DeclaredScanCheck = DeclaredScanCheck {
    declaration: checks::logged_errors_declaration,
    title: checks::logged_errors_title,
    description: checks::logged_errors_description,
    sources: &[],
    observed: |snapshot| snapshot.log_failures().next().is_some(),
    bind: |origin, snapshot| {
        let failures = snapshot.log_failures().map(|row| checks::LogFailureReading {
            query_id: &row.query_id,
            code: &row.code,
            statement: &row.statement,
            count: row.count,
            last_at: row.last_at.as_deref(),
        });
        Box::new(checks::bind_logged_errors(origin, failures.collect()))
    },
};

pub(crate) const SQLITE_FILE_READ: CaptureRegistration = CaptureRegistration {
    claims: selected::claims,
    projection: None,
    catalog: Some(crate::retained_synthesis::collected_evidence::catalogs::project_sqlite_catalog),
    setting: Some(selected::project_setting),
    check_description: selected::check_description,
    check_record: selected::check_record,
    plain_records: true,
};

pub(crate) const SQLITE_WAL_READ: CaptureRegistration = CaptureRegistration {
    claims: selected::claims_operational,
    projection: Some(&selected::WalProjection),
    catalog: None,
    setting: None,
    ..SQLITE_FILE_READ
};

const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: culprit_sqlite_knowledge::catalog::EDITOR_COLUMNS,
    databases: culprit_sqlite_knowledge::catalog::EDITOR_DATABASES,
    supplemental: Some(SupplementalCatalogQueries {
        list_tables: culprit_sqlite_knowledge::catalog::EDITOR_VIRTUAL_TABLES,
        columns_for: culprit_sqlite_knowledge::catalog::editor_virtual_columns,
    }),
};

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
    fn bind_scan_checks<'a>(
        &self,
        snapshot: &'a crate::SnapshotDraft,
    ) -> crate::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        Ok(vec![LOGGED_ERRORS_CHECK.for_snapshot(snapshot)?, WAL_CHECK.for_snapshot(snapshot)?])
    }

    fn configuration_check<'s>(
        &self,
        _snapshot: &'s crate::SnapshotDraft,
        _access: crate::EngineAccess,
        _plans: crate::CheckPlans<'_>,
    ) -> crate::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        Ok(Some(Box::new(culprit_sqlite_knowledge::checks::ConfigDiagnosis)))
    }

    fn record_profile(&self) -> Option<&'static super::Profile> {
        Some(&culprit_sqlite_portable::PROFILE)
    }

    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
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

    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Good,
            empty_message: guidance::REPLICATION_EMPTY,
        }
    }

    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::Unavailable { explanation: guidance::WAIT_UNAVAILABLE, source: None }
    }

    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        match guidance::existing_index_change(change.server(), change.index.is_disabled, &change.index.name, || {
            change.qualified_name(portable::PROFILE.dialect())
        }) {
            guidance::ExistingIndexChange::Separate { reason } => change.separate_index(|| reason),
            guidance::ExistingIndexChange::Restore { sql, summary } => change.restore(Some(sql), summary),
        }
    }

    fn compare_engine_observations(&self, previous: &crate::SnapshotDraft, current: &mut crate::SnapshotDraft) {
        if let Some(health) = crate::facts::sqlite::file_health_mut(current) {
            health.record_baseline(crate::facts::sqlite::file_health(previous), crate::ScanReference::from(previous));
        }
    }

    fn snapshot_baseline_reference<'a>(
        &self,
        snapshot: &'a crate::SnapshotDraft,
    ) -> Option<&'a crate::operations::CounterReading> {
        crate::facts::sqlite::file_health(snapshot).and_then(|s| s.before.as_ref())
    }

    fn table_ddl_skips_undefined_secondary_indexes(&self) -> bool {
        guidance::SKIP_UNDEFINED_SECONDARY_INDEX_DDL
    }
}

#[cfg(test)]
mod tests;
