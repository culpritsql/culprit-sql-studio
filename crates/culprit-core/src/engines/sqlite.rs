//! SQLite: a file the application opens itself, which Culprit opens read-only. No server to hold sessions, waits or
//! deadlocks; EXPLAIN QUERY PLAN has the access path only; a query log is one period, with none to compare.

use super::NativeEngineSpec;

use crate::facts::sqlite::selected;
use crate::retained_synthesis::collected_evidence::native_operations::{CaptureRegistration, ReadProjection};
use culprit_sqlite_knowledge::guidance;

pub(super) struct Sqlite;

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

impl NativeEngineSpec for Sqlite {
    super::provide_policies! {
        catalog: NativeCatalogPolicy,
        checks: NativeChecks,
        history: NativeHistory,
    }

    super::decline_policies! {
        cached_plans: NativeCachedPlans,
        cleanup: NativeCleanup,
        commit_pipeline: NativeCommitPipeline,
        diagnostic_inputs: NativeDiagnosticInputs,
        digest: NativeDigest,
        evidence: NativeCheckEvidence,
        incidents: NativeIncidentReports,
        operational: NativeOperationalReports,
        pressure: NativePressure,
        publication: NativeOperationalPublication,
        query_history: NativeQueryHistory,
        requests: NativeRequests,
        retained_settings: NativeRetainedSettings,
        samples: NativeSamples,
        scan: NativeScan,
        sections: NativeSections,
        session_census: NativeCensus,
        snapshot_redaction: NativeSnapshotRedaction,
        source_scope: NativeSourceScope,
        statements: NativeStatementCounters,
    }

    fn retained_catalog(&self) -> Box<dyn crate::retained_synthesis::collected_evidence::catalogs::CatalogProjection> {
        Box::new(crate::retained_synthesis::collected_evidence::catalogs::SettingsOnly)
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
        None
    }
}

impl super::NativeChecks for Sqlite {
    fn configuration<'s>(
        &self,
        source: crate::ResolvedSnapshot<'s>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        source.access().require_owner(culprit_sqlite_knowledge::ID)?;
        let snapshot = source.wire();
        let broken = crate::facts::sqlite::broken_foreign_keys(snapshot);
        Ok(Some(Box::new(culprit_sqlite_knowledge::checks::bind_config(snapshot.section_origin()?, broken))))
    }
}

impl super::NativeHistory for Sqlite {
    fn compare_observations(&self, previous: &crate::SnapshotDraft, current: &mut crate::SnapshotDraft) {
        if let Some(health) = crate::facts::sqlite::file_health_mut(current) {
            health.record_baseline(
                crate::facts::sqlite::file_health(previous),
                culprit_model::identity::ScanReference::from(previous),
            );
        }
    }

    fn baseline_references(&self, snapshot: &crate::SnapshotDraft) -> Vec<culprit_model::BaselineReference> {
        let before = crate::facts::sqlite::file_health(snapshot).and_then(|health| health.before.as_ref());
        let purpose = culprit_model::BaselinePurpose::Operations;
        before
            .map(|before| culprit_model::BaselineReference::new(purpose, &before.at, before.reference.as_ref()))
            .into_iter()
            .collect()
    }
}

impl super::NativeCatalogPolicy for Sqlite {
    fn table_ddl_source(
        &self,
        table: &crate::TableStat,
        _primary_key: Option<&crate::IndexStat>,
    ) -> culprit_model::catalog::TableDdlSource {
        guidance::table_ddl_source(table.is_virtual())
    }
}
