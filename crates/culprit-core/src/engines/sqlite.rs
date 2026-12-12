//! SQLite: a file the application opens itself, which Culprit opens read-only. No server to hold sessions, waits or
//! deadlocks; EXPLAIN QUERY PLAN has the access path only; a query log is one period, with none to compare.

use super::{
    EditorCatalogQueries, ExistingIndexAdvice, ExistingIndexChange, MissingWaitEvidence, NativeEngineSpec,
    OperationalDashboard, SupplementalCatalogQueries,
};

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
    catalog_section: Some(selected::catalog_section),
    setting: Some(selected::project_setting),
    check_description: selected::check_description,
    check_record: selected::check_record,
    plain_records: true,
};

pub(crate) const SQLITE_WAL_READ: CaptureRegistration = CaptureRegistration {
    claims: selected::claims_operational,
    projection: Some(&selected::WalProjection),
    catalog: None,
    catalog_section: None,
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

const ARCHIVE_PLACEHOLDERS: &[&str] = &crate::source_id::ordered_archive_sources::<
    { culprit_sqlite_knowledge::reads::ARCHIVE_SOURCES.len() + crate::source_id::ARCHIVE_FRAMEWORK_SOURCES.len() },
>(&culprit_sqlite_knowledge::reads::ARCHIVE_SOURCES);

static SQL_LINT_CONTRIBUTION: culprit_checks::sql_lint::SqlLintContribution =
    culprit_checks::sql_lint::SqlLintContribution {
        volatile_default_functions: &["RANDOM"],
        transaction_begin_keywords: &["DEFERRED", "IMMEDIATE", "EXCLUSIVE"],
        ..culprit_checks::sql_lint::SqlLintContribution::EMPTY
    };

pub(crate) static ANALYSIS_POLICY: culprit_check_kit::engine_policy::EngineAnalysisPolicy =
    culprit_check_kit::engine_policy::EngineAnalysisPolicy {
        id: &portable::ID,
        plan: &culprit_check_kit::engine_policy::PlanAnalysisPolicy::DEFAULT,
        brief_rules: &portable::BRIEF_RULES,
        non_config_settings: &[],
        short_plan_rule_labels: &[],
        connection_detail_signals: &[],
    };

impl NativeEngineSpec for Sqlite {
    fn sql_lint_contribution(&self) -> &'static culprit_checks::sql_lint::SqlLintContribution {
        &SQL_LINT_CONTRIBUTION
    }

    fn plan_rule_labels(&self) -> &'static [culprit_check_kit::plan_rule_labels::RuleLabel] {
        culprit_sqlite_portable::plan::PLAN_RULE_LABELS
    }

    fn local_wait_words(&self) -> Option<fn() -> String> {
        Some(culprit_sqlite_knowledge::checks::run_variation_words)
    }

    fn cleanup_check_words(&self) -> Option<culprit_check_kit::maintenance::CleanupWords> {
        Some(culprit_sqlite_knowledge::checks::CLEANUP_CHECK_WORDS)
    }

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

    fn recognizes_public_setting(&self, scope: &str, name: &str) -> bool {
        matches!(scope, "file" | "database")
            && culprit_sqlite_knowledge::file::FilePragma::ALL.iter().any(|pragma| pragma.name() == name)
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
        match guidance::existing_index_change(
            change.server(),
            change.index.is_disabled,
            &change.index.name,
            &change.index.schema,
        ) {
            guidance::ExistingIndexChange::Separate { reason } => change.separate_index(|| reason),
            guidance::ExistingIndexChange::Restore { sql, summary } => change.restore(Some(sql.into()), summary),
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
