//! SQL Server page-wait writer and task-holder focus planning.
use super::{
    ActivityObservation, ActivityRequestFocus, ActivityScopeBasis, CollectionDescription, DiagnosticEpisode,
    DiagnosticEvidenceRef, DiagnosticFocus, DiagnosticFocusPlan, DiagnosticSignal, PageWaitFocusPlan, Result, invalid,
};
use crate::telemetry::{
    ActivityFrameEvidence, ActivityWaitFocus, DiagnosticActivityRow, DiagnosticReport, MssqlDiagnosticFocus,
    MssqlDiagnosticSignal, NativeDiagnosticReport, PageTaskHolderFocus, PageWaitObservation, PageWaitWriterFocus,
    TelemetryRecord,
};
use culprit_protocol::collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity};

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
        let focus = match self.original_request_focus(source, original, reference)? {
            Ok(focus) => focus,
            Err(part) => return Ok(part.into()),
        };
        if let Some(part) = focus.partition.missing_part() {
            return Ok(part.into());
        }
        if original.scope != ActivityScopeBasis::RequestDatabase {
            return Ok(MissingIdentity::Database.into());
        }
        if statement_identity.is_none() {
            return Ok(MissingIdentity::Statement.into());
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

/// The incident of the same task, also when the login may not see its page and no question can be planned.
pub(crate) fn page_task_signal(
    page_source: &CollectionDescription,
    record: &TelemetryRecord,
    reference: &DiagnosticEvidenceRef,
    frame: &ActivityFrameEvidence<'_>,
) -> Result<Option<DiagnosticSignal>> {
    let page = original_page(page_source, record, reference)?;
    Ok(MssqlDiagnosticSignal::from_page(page_source, page, reference, frame)?.map(DiagnosticSignal::Mssql))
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

    /// Verify a newly opened episode's scope and any paired-activity focus contract (`W9`).
    pub fn verify_new_episode_scope(
        &self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
        reference: &DiagnosticEvidenceRef,
        original_activity: Option<&ActivityFrameEvidence<'_>>,
    ) -> Result<()> {
        use culprit_model::error_detail::DeliveryProblem;
        let integrity = || culprit_model::locate_error!(DeliveryProblem::Integrity.error());
        if self.signal.task_point().is_some() {
            let frame = original_activity.ok_or_else(integrity)?;
            let own =
                self.is_valid() && page_task_signal(source, record, reference, frame)?.as_ref() == Some(&self.signal);
            if !own || self.scope != frame.source().diagnostic_scope()? {
                return Err(integrity());
            }
        } else if self.scope != source.diagnostic_scope()? {
            return Err(integrity());
        }
        Ok(())
    }

    /// Classify any paired-evidence requirement needed to plan `selector` for this episode (`W9`).
    pub fn paired_focus_requirement<'a>(
        &'a self,
        selector: &crate::telemetry::RecipeSelector,
    ) -> Option<culprit_protocol::collector_diagnostics::PairedFocusRequirement<'a>> {
        use culprit_protocol::collector_diagnostics::PairedFocusRequirement;
        if let Some(point) = self.signal.task_point() {
            return Some(PairedFocusRequirement::PairedOriginal { primary: point.page, activity_parent: point.parent });
        }
        if let Some(DiagnosticReport::Native(NativeDiagnosticReport::PageWait { observation, .. })) = &self.report {
            return Some(PairedFocusRequirement::FocusedFollowup { observation });
        }
        if selector.requires_original_population() {
            return Some(PairedFocusRequirement::OriginalPopulation { activity_evidence: &self.first });
        }
        None
    }

    /// Plan an original-population investigation from the authenticated trigger Activity frame (`W9`).
    pub fn plan_original_population_focus(&self, frame: &ActivityFrameEvidence<'_>) -> Result<DiagnosticFocusPlan> {
        self.plan_page_wait_tasks_focus(frame)
    }

    /// Plan and verify a paired-original investigation from its primary observation and parent Activity frame (`W9`).
    pub fn plan_paired_original_focus(
        &self,
        primary_source: &CollectionDescription,
        primary_record: &TelemetryRecord,
        primary_ref: &DiagnosticEvidenceRef,
        activity_frame: &ActivityFrameEvidence<'_>,
    ) -> Result<DiagnosticFocusPlan> {
        use culprit_model::error_detail::DeliveryProblem;
        let plan = plan_page_task_holder_focus(primary_source, primary_record, primary_ref, activity_frame)?;
        if let DiagnosticFocusPlan::Ready(focus) = &plan
            && !self.matches_focus(focus)
        {
            return Err(culprit_model::locate_error!(DeliveryProblem::Integrity.error()));
        }
        Ok(plan)
    }

    /// Plan a second-stage followup investigation from a prior focused observation and its parent Activity frame (`W9`).
    pub fn plan_focused_followup(
        &self,
        focused_source: &CollectionDescription,
        focused_record: &TelemetryRecord,
        focused_ref: &DiagnosticEvidenceRef,
        parent_source: &CollectionDescription,
        parent_frame: &ActivityFrameEvidence<'_>,
    ) -> Result<DiagnosticFocusPlan> {
        use culprit_model::error_detail::DeliveryProblem;
        let Some(result) = focused_source.focused_page_wait() else {
            return Err(culprit_model::locate_error!(DeliveryProblem::Integrity.error()));
        };
        let original = &result.focus.participant;
        match self.plan_page_wait_writers(focused_source, focused_record, focused_ref, &result.focus, parent_frame)? {
            DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::Unsupported) => {
                // An outside-database or unsupported mapping still owes its original question on a separately
                // admitted explicit shared owner. It never authorizes a writer lookup or a new database owner.
                self.plan_focus(parent_source, &original.original, &original.parent)
            }
            plan => Ok(plan),
        }
    }
}
