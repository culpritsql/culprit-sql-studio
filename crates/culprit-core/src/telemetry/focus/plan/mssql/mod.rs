//! SQL Server page-wait writer and task-holder focus planning.
use super::{
    ActivityObservation, ActivityRequestFocus, ActivityScopeBasis, CollectionDescription, DiagnosticAnalysisIssue,
    DiagnosticEpisode, DiagnosticEvidenceRef, DiagnosticFocus, DiagnosticFocusPlan, DiagnosticSignal,
    PageWaitFocusPlan, Result, invalid,
};
use crate::telemetry::{
    ActivityFrameEvidence, ActivityWaitFocus, DiagnosticActivityRow, DiagnosticReport, MssqlDiagnosticFocus,
    MssqlDiagnosticSignal, NativeDiagnosticReport, PageTaskHolderFocus, PageWaitObservation, PageWaitWriterFocus,
    TelemetryRecord,
};

/// Receipt consistency over the exact canonical page row. Its caller authenticates the manifest/storage;
/// serialization alone cannot grant a native member, original role or a durable capture revision.
fn original_page<'r>(
    source: &CollectionDescription,
    record: &'r TelemetryRecord,
    reference: &DiagnosticEvidenceRef,
) -> Result<&'r PageWaitObservation> {
    let Some(page) = record.operational().and_then(|row| row.body.page_wait()) else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    if !crate::telemetry::page_wait_fits_source(page, source)
        || !source.observation.snapshot().is_some_and(|snapshot| reference.row_ordinal < snapshot.records)
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    reference.validate_canonical_record(source, record)?;
    Ok(page)
}

impl DiagnosticEpisode {
    pub(super) fn plan_mssql_request(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<DiagnosticFocusPlan> {
        if matches!(self.signal, DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageWait { .. })) {
            return Ok(self
                .plan_page_wait_focus(source, original, reference)?
                .bind(|focus| DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageWait { focus })));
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

    /// Reconstruct a question from an original baseline row authenticated by the caller's outbox/recovery owner.
    /// Receipt derivation checks consistency here; it cannot prove manifest membership or authenticate storage.
    /// Native visibility may be partial, and a resolved episode may still owe analysis of its original evidence.
    pub fn plan_page_wait_focus(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<PageWaitFocusPlan> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let DiagnosticSignal::Mssql(signal @ MssqlDiagnosticSignal::PageWait { .. }) = &self.signal else {
            return Ok(PageWaitFocusPlan::NotRequired);
        };
        if !self.owes_primary_analysis() {
            return Ok(PageWaitFocusPlan::NotRequired);
        }
        DiagnosticActivityRow { reference, observation: original }.verify(source, &reference.capture_ref())?;
        let scope = self.activity_scope_for_trigger(source, original)?;
        if scope.source != self.scope.source
            || scope.target.telemetry_id()? != self.scope.target.telemetry_id()?
            || scope.population != self.scope.population
            || scope.measurement_scope != self.scope.measurement_scope
            || scope.partition != self.scope.partition
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let participant = ActivityRequestFocus::from_original(source, original, reference)?;
        let plan = signal.plan_page_wait(self.scope.native_epoch.is_some(), participant, original);
        if let PageWaitFocusPlan::Ready(focus) = &plan
            && !self.matches_page_wait_focus(focus)
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(plan)
    }
}

/// An explicit parallel task retains its page receipt and the earlier complete Activity frame.
pub fn plan_page_task_holder_focus(
    page_source: &CollectionDescription,
    record: &TelemetryRecord,
    reference: &DiagnosticEvidenceRef,
    frame: &ActivityFrameEvidence<'_>,
) -> Result<DiagnosticFocusPlan> {
    let page = original_page(page_source, record, reference)?;
    Ok(PageTaskHolderFocus::plan(page_source, page, reference, frame)?
        .bind(|focus| DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageTaskHolders { focus })))
}

/// Reconstruct bounded candidates from a caller-authenticated original frame. The original page and every
/// selected request retain separate receipts; this proves neither latch ownership nor all possible writers.
pub fn plan_page_wait_writer_focus(
    page_source: &CollectionDescription,
    record: &TelemetryRecord,
    reference: &DiagnosticEvidenceRef,
    original: &ActivityWaitFocus,
    frame: &ActivityFrameEvidence<'_>,
) -> Result<DiagnosticFocusPlan> {
    let page = original_page(page_source, record, reference)?;
    let result = page_source.focused_page_wait().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    if result.focus != *original || !result.accepts_observation(page) {
        return Err(culprit_model::locate_error!(invalid()));
    }

    Ok(PageWaitWriterFocus::plan(page_source, page, reference, original, frame)?
        .bind(|focus| DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageWaitWriters { focus })))
}

impl DiagnosticEpisode {
    /// Continue the same incident after its page mapping. Neither a newer Activity frame nor a different page
    /// result can replace the original population selected by that first-stage question.
    pub fn plan_page_wait_writers(
        &self,
        page_source: &CollectionDescription,
        record: &TelemetryRecord,
        reference: &DiagnosticEvidenceRef,
        original: &ActivityWaitFocus,
        frame: &ActivityFrameEvidence<'_>,
    ) -> Result<DiagnosticFocusPlan> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if !self.owes_primary_analysis() {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        let Some(DiagnosticReport::Native(NativeDiagnosticReport::PageWait { observation, .. })) = &self.report else {
            return Ok(DiagnosticFocusPlan::NotRequired);
        };
        if observation != reference || !self.matches_page_wait_focus(original) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        plan_page_wait_writer_focus(page_source, record, reference, original, frame)
    }
}
