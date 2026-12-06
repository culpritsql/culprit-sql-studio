//! SQL Server diagnostic observation admission and cleanup-horizon recovery checks.
use super::RetainedDiagnosticRoute;
use crate::telemetry::SourceObservation;

mod tasks;
pub use tasks::observe_diagnostic_page_task;

impl SourceObservation {
    pub fn retained_diagnostic_route(&self) -> Option<RetainedDiagnosticRoute<'_>> {
        use crate::facts::{EngineFact, MssqlFact};
        let Self::Snapshot { header: None, scope: Some(EngineFact::Mssql(fact)), .. } = self else { return None };
        Some(match fact {
            MssqlFact::PageWaitWritersScope { .. } | MssqlFact::PageTaskHoldersScope { .. } => {
                RetainedDiagnosticRoute::VerifyPageParents
            }
            MssqlFact::PageWaitTargetsScope { original_activity: Some(activity), .. } => {
                RetainedDiagnosticRoute::AnalyzePageTasks(activity)
            }
            MssqlFact::FocusedPageWaitScope { .. } => RetainedDiagnosticRoute::AttachPageContext,
            MssqlFact::FocusedCompilationAdmissionScope { .. } => RetainedDiagnosticRoute::QualifyCompilationAdmission,
            _ => return None,
        })
    }
}
