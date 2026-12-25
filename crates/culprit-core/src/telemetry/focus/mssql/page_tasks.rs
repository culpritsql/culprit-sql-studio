//! An existing incident can justify one bounded native task population from its exact earlier Activity frame.
//! The incident request is a trigger, not a claim that every observed task belongs to that request.
use crate::telemetry::MssqlDiagnosticFocus;
use crate::telemetry::{
    ActivityFrameEvidence, ActivityRequestFocus, DiagnosticEpisode, DiagnosticFocus, DiagnosticFocusPlan,
    DiagnosticSignal,
};
use culprit_model::error::Result;
use culprit_mssql::request_work::participant::{MssqlRequestFocus, waits_for_its_workers};
use culprit_protocol::{
    ActivityCondition,
    collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity},
};
use culprit_protocol::{CollectionStop, NativeReadContext};

impl DiagnosticEpisode {
    pub fn matches_page_wait_tasks_focus(&self, focus: &ActivityRequestFocus, context: &NativeReadContext) -> bool {
        focus.parent == self.first
            && self.matches_request_origin(focus)
            && focus.is_page_wait_tasks_focus(context)
            && matches!(self.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
    }

    /// Callers authenticate the original capture and look the question up in the source's catalog. Only a request whose
    /// first poll shows it waiting for its workers has tasks worth asking about. This grants no native work.
    pub fn plan_page_wait_tasks_focus(&self, frame: &ActivityFrameEvidence<'_>) -> Result<DiagnosticFocusPlan> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        if !self.owes_primary_analysis()
            || !matches!(self.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
        {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        if !frame.read_complete() {
            return Ok(DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::EvidenceUnavailable));
        }
        let Some(original) = self.signal.activity_key().and_then(|key| frame.row(key)) else {
            return Ok(MissingIdentity::Original.into());
        };
        let Some(reference) = original.reference else {
            return Ok(MissingIdentity::Original.into());
        };
        if *reference != self.first {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        if !waits_for_its_workers(original.observation) {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        let focus = match self.original_request_focus(frame.source(), original.observation, reference)? {
            Ok(focus) => focus,
            Err(part) => return Ok(part.into()),
        };
        let context = frame.context();
        if !focus.is_page_wait_tasks_focus(context) {
            let of_request = match focus.statement_identity {
                None => MissingIdentity::Statement,
                Some(_) => MissingIdentity::Database,
            };
            return Ok(context.missing_part().unwrap_or(of_request).into());
        }
        if !self.matches_page_wait_tasks_focus(&focus, context) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let original_requests = MssqlDiagnosticFocus::page_wait_task_requests(frame)?.asked_about(&focus.original.key);
        Ok(DiagnosticFocusPlan::Ready(Box::new(DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageWaitTasks {
            focus: Box::new(focus),
            original_context: Box::new(context.clone()),
            original_requests,
        }))))
    }
}
