//! SQL Server diagnostic observation admission and cleanup-horizon recovery checks.
use super::*;

mod tasks;
pub use tasks::observe_diagnostic_page_task;

/// Complete native negative of this one current boundary; zero bytes, another oldest transaction, missing bodies
/// and partial/denied sources establish neither disappearance nor global cleanup health.
pub(super) fn cleared_boundary_source(
    source: &CollectionDescription,
    rows: &[DiagnosticOriginalRow<'_>],
) -> Option<String> {
    if diagnostic_original_source_kind(source) != Some(DiagnosticSourceKind::Cleanup)
        || source.target.engine() != crate::engine_ids::MSSQL
    {
        return None;
    }
    let snapshot = source.observation.snapshot()?;
    let mut horizon = None;
    for row in rows {
        let TelemetryRecord::Operational(row) = row.record else {
            return None;
        };
        if let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlCleanupHorizon(boundary),
        )) = &row.body
            && horizon.replace((row.source.as_str(), boundary)).is_some()
        {
            return None;
        }
    }
    let (native_source, boundary) = horizon?;
    (boundary.oldest_confirmed.is_none()
        && snapshot.sources.iter().any(|coverage| {
            coverage.source == native_source
                && coverage.records == 1
                && coverage.complete_scope
                && coverage.state == crate::SourceState::Collected
                && coverage.error_code.is_none()
                && coverage.stopped.is_none()
        }))
    .then(|| native_source.to_owned())
}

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
