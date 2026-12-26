//! SQL Server and Azure SQL.

use super::NativeEngineSpec;

mod analysis;
mod catalog;
mod diagnostics;
mod operations;
pub(crate) mod suspect_pages;

pub(super) struct Mssql;

impl NativeEngineSpec for Mssql {
    super::provide_policies! {
        checks: NativeChecks,
        commit_pipeline: NativeCommitPipeline,
        diagnostic_inputs: NativeDiagnosticInputs,
        incidents: NativeIncidentReports,
        pressure: NativePressure,
        publication: NativeOperationalPublication,
        requests: NativeRequests,
        scan: NativeScan,
        source_scope: NativeSourceScope,
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
        Some(self)
    }
}
