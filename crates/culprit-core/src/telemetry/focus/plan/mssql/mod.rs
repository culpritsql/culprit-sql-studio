//! SQL Server page-wait writer and task-holder focus planning.
use super::{
    ActivityObservation, ActivityScopeBasis, CollectionDescription, DiagnosticAnalysisIssue, DiagnosticEpisode,
    DiagnosticEvidenceRef, DiagnosticFocus, DiagnosticFocusPlan, DiagnosticSignal, PageWaitFocusPlan, Result, invalid,
};
use crate::telemetry::MssqlDiagnosticFocus;
use crate::telemetry::MssqlDiagnosticSignal;
use crate::telemetry::{PageWaitObservation, TelemetryRecord};

mod holders;
mod writers;
pub use holders::plan_page_task_holder_focus;
pub use writers::{plan_page_wait_writer_focus, supports_page_wait_writers};

/// Receipt consistency over the exact canonical page row. Its caller authenticates the manifest/storage;
/// serialization alone cannot grant a native member, original role or a durable capture revision.
fn verify_page_reference(
    source: &CollectionDescription,
    page: &PageWaitObservation,
    reference: &DiagnosticEvidenceRef,
) -> Result<()> {
    if !crate::telemetry::page_wait_fits_source(page, source)
        || !source.observation.snapshot().is_some_and(|snapshot| reference.row_ordinal < snapshot.records)
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let row = crate::Observation::sample(
        page.source.clone(),
        page.key()?,
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(Box::new(
            page.clone(),
        )))),
    );
    reference.validate_canonical_record(source, &TelemetryRecord::Operational(row))
}

impl DiagnosticEpisode {
    pub(super) fn plan_mssql_request(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<DiagnosticFocusPlan> {
        if matches!(self.signal, DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageWait { .. })) {
            return Ok(match self.plan_page_wait_focus(source, original, reference)? {
                PageWaitFocusPlan::Ready(focus) => {
                    DiagnosticFocusPlan::Ready(Box::new(DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageWait {
                        focus,
                    })))
                }
                PageWaitFocusPlan::Unavailable(issue) => DiagnosticFocusPlan::Unavailable(issue),
                PageWaitFocusPlan::NotRequired => DiagnosticFocusPlan::NotRequired,
            });
        }
        let (statement_identity, compilation) = match &self.signal {
            DiagnosticSignal::Mssql(MssqlDiagnosticSignal::RequestMemory { statement_identity, .. }) => {
                (statement_identity, false)
            }
            DiagnosticSignal::Mssql(MssqlDiagnosticSignal::CompilationAdmission { statement_identity, .. }) => {
                (statement_identity, true)
            }
            _ => return Ok(DiagnosticFocusPlan::NotRequired),
        };
        let Some(focus) = self.original_request_focus(source, original, reference)? else {
            return Ok(DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity));
        };
        if statement_identity.is_none()
            || focus.partition.native_epoch().is_none()
            || original.scope != ActivityScopeBasis::RequestDatabase
        {
            return Ok(DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity));
        }
        let question = if compilation {
            DiagnosticFocus::Mssql(MssqlDiagnosticFocus::CompilationAdmission { focus: Box::new(focus) })
        } else {
            DiagnosticFocus::Mssql(MssqlDiagnosticFocus::RequestMemory { focus: Box::new(focus) })
        };
        if !question.matches_parent(source, original, reference) || !self.matches_focus(&question) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(DiagnosticFocusPlan::Ready(Box::new(question)))
    }
}
