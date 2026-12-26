//! SQL Server and Azure SQL.

use super::NativeEngineSpec;
use crate::retained_synthesis::collected_evidence::catalogs;

mod analysis;
mod catalog;
mod diagnostics;
mod digest;
mod history;
mod operations;
mod sessions;
mod sharing;
pub(crate) mod suspect_pages;

pub(super) struct Mssql;

impl NativeEngineSpec for Mssql {
    super::provide_policies! {
        cached_plans: NativeCachedPlans,
        checks: NativeChecks,
        cleanup: NativeCleanup,
        commit_pipeline: NativeCommitPipeline,
        diagnostic_inputs: NativeDiagnosticInputs,
        digest: NativeDigest,
        evidence: NativeCheckEvidence,
        history: NativeHistory,
        incidents: NativeIncidentReports,
        operational: NativeOperationalReports,
        pressure: NativePressure,
        publication: NativeOperationalPublication,
        query_history: NativeQueryHistory,
        requests: NativeRequests,
        samples: NativeSamples,
        scan: NativeScan,
        session_census: NativeCensus,
        snapshot_redaction: NativeSnapshotRedaction,
        source_scope: NativeSourceScope,
    }

    super::decline_policies! {
        catalog: NativeCatalogPolicy,
        retained_settings: NativeRetainedSettings,
        sections: NativeSections,
        statements: NativeStatementCounters,
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_mssql::synthesis::catalog_projection::RetainedCatalog::default())
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
        Some(self)
    }
}
