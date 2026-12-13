//! SQL Server diagnostic observation admission and cleanup-horizon recovery checks.
use crate::telemetry::{CollectionDescription, SourceObservation};
use culprit_protocol::collector_diagnostics::RetainedRoute;

mod tasks;
pub use tasks::observe_diagnostic_page_task;

impl CollectionDescription {
    pub fn retained_diagnostic_route(&self) -> Option<RetainedRoute<'_>> {
        use crate::facts::{EngineFact, MssqlFact};
        let SourceObservation::Snapshot { header: None, scope: Some(EngineFact::Mssql(fact)), .. } = &self.observation
        else {
            return None;
        };
        Some(match fact {
            MssqlFact::PageWaitWritersScope { .. } | MssqlFact::PageTaskHoldersScope { .. } => {
                RetainedRoute::VerifyParents
            }
            MssqlFact::PageWaitTargetsScope { original_activity: Some(activity), .. } => {
                RetainedRoute::AnalyzeTasks(activity)
            }
            MssqlFact::FocusedPageWaitScope { .. } => RetainedRoute::AttachContext,
            MssqlFact::FocusedCompilationAdmissionScope { .. } => RetainedRoute::QualifyQuestions,
            _ => return None,
        })
    }
}
