//! SQLite: a file the application opens itself, which Culprit opens read-only. No server to hold sessions, waits or
//! deadlocks; EXPLAIN QUERY PLAN has the access path only; a query log is one period, with none to compare.

use super::{NativeEngineSpec, OperationalDashboard};

use crate::analysis::DeclaredScanCheck;
use crate::facts::sqlite::selected;
use crate::retained_synthesis::collected_evidence::native_operations::{CaptureRegistration, ReadProjection};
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
    claims: culprit_sqlite_knowledge::reads::claims,
    meaning: ReadProjection::Catalog {
        project: crate::retained_synthesis::collected_evidence::catalogs::project_sqlite_catalog,
        section: selected::catalog_section,
        setting: culprit_sqlite_knowledge::selected::project_retained_setting,
    },
    check_description: selected::check_description,
    check_record: selected::check_record,
    plain_records: true,
};

pub(crate) const SQLITE_WAL_READ: CaptureRegistration = CaptureRegistration {
    claims: culprit_sqlite_knowledge::reads::claims_operational,
    meaning: ReadProjection::Operational(&selected::WalProjection),
    ..SQLITE_FILE_READ
};

static PLAN_ANALYSIS_POLICY: culprit_check_kit::engine_policy::PlanAnalysisPolicy =
    culprit_check_kit::engine_policy::PlanAnalysisPolicy {
        insight_rules: culprit_sqlite_knowledge::plan_labels::PLAN_RULES,
        ..culprit_check_kit::engine_policy::PlanAnalysisPolicy::DEFAULT
    };

pub(crate) static ANALYSIS_POLICY: culprit_check_kit::engine_policy::EngineAnalysisPolicy =
    culprit_check_kit::engine_policy::EngineAnalysisPolicy {
        id: &portable::ID,
        statements: culprit_check_kit::query_health::StatementPolicy::EMPTY,
        large_value_advice: None,
        assess_statistics: |_| Default::default(),
        foreign_key_words: culprit_sqlite_knowledge::foreign_key_words::FOREIGN_KEYS,
        new_index_cost: None,
        modify_existing_index: culprit_sqlite_knowledge::guidance::modify_existing_index,
        plan: &PLAN_ANALYSIS_POLICY,
        brief_rules: &portable::BRIEF_RULES,
        non_config_settings: &[],
        short_plan_rule_labels: &[],
        connection_detail_signals: &[],
    };

impl NativeEngineSpec for Sqlite {
    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_sqlite_knowledge::sql_lint::CONTRIBUTION
    }

    fn cleanup_check_words(&self) -> Option<culprit_check_kit::maintenance::CleanupWords> {
        Some(culprit_sqlite_knowledge::checks::CLEANUP_CHECK_WORDS)
    }

    fn bind_scan_checks<'a>(
        &self,
        snapshot: &'a crate::SnapshotDraft,
    ) -> culprit_model::error::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        Ok(vec![LOGGED_ERRORS_CHECK.for_snapshot(snapshot)?, WAL_CHECK.for_snapshot(snapshot)?])
    }

    fn configuration_check<'s>(
        &self,
        _snapshot: &'s crate::SnapshotDraft,
        _access: culprit_model::engine_access::EngineAccess,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        Ok(Some(Box::new(culprit_sqlite_knowledge::checks::ConfigDiagnosis)))
    }

    fn recognizes_public_setting(&self, scope: &str, name: &str) -> bool {
        matches!(scope, "file" | "database")
            && culprit_sqlite_knowledge::file::FilePragma::ALL.iter().any(|pragma| pragma.name() == name)
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        Some(&culprit_sqlite_portable::PROFILE)
    }

    fn scan_sources(&self) -> &'static culprit_protocol::scan_sources::ScanSources<&'static [&'static str]> {
        crate::source_id::bind_scan_sources!(culprit_sqlite_knowledge::reads::SCAN_SOURCES)
    }

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        Some(culprit_sqlite_knowledge::catalog::EDITOR_CATALOG)
    }

    fn operational_dashboard(
        &self,
        input: &OperationalDashboard<'_>,
    ) -> culprit_checks::views::dashboard::health::OperationalTiles {
        input.readings.replica_lag(
            &input.findings,
            None,
            culprit_model::reports::dashboard::TileStatus::Good,
            guidance::REPLICATION_EMPTY,
        )
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        &culprit_sqlite_knowledge::wait_policy::RULES
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        &culprit_sqlite_knowledge::wait_policy::WAITS
    }

    fn compare_engine_observations(&self, previous: &crate::SnapshotDraft, current: &mut crate::SnapshotDraft) {
        if let Some(health) = crate::facts::sqlite::file_health_mut(current) {
            health.record_baseline(
                crate::facts::sqlite::file_health(previous),
                culprit_model::identity::ScanReference::from(previous),
            );
        }
    }

    fn snapshot_baseline_reference<'a>(
        &self,
        snapshot: &'a crate::SnapshotDraft,
    ) -> Option<&'a culprit_model::measurement::CounterReading> {
        crate::facts::sqlite::file_health(snapshot).and_then(|s| s.before.as_ref())
    }

    fn table_ddl_source(
        &self,
        table: &crate::TableStat,
        _primary_key: Option<&crate::IndexStat>,
    ) -> culprit_model::catalog::TableDdlSource {
        guidance::table_ddl_source(table.is_virtual())
    }
}

#[cfg(test)]
mod tests;
