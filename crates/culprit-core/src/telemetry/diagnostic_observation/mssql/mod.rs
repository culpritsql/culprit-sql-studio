//! SQL Server diagnostic observation admission and cleanup-horizon recovery checks.
use super::RetainedDiagnosticRoute;
use crate::telemetry::{CollectionDescription, SourceObservation};

mod tasks;
pub use tasks::observe_diagnostic_page_task;

impl CollectionDescription {
    pub fn retained_diagnostic_route(&self) -> Option<RetainedDiagnosticRoute<'_>> {
        use crate::facts::{EngineFact, MssqlFact};
        let SourceObservation::Snapshot { header: None, scope: Some(EngineFact::Mssql(fact)), .. } = &self.observation
        else {
            return None;
        };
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
