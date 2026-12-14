//! An existing incident can justify one bounded native task population from its exact earlier Activity frame.
//! The incident request is a trigger, not a claim that every observed task belongs to that request.
use crate::telemetry::MssqlDiagnosticFocus;
use crate::telemetry::{
    ActivityFrameEvidence, ActivityRequestFocus, DiagnosticEpisode, DiagnosticFocus, DiagnosticFocusPlan,
    DiagnosticSignal,
};
use culprit_model::ActivityScopeBasis;
use culprit_model::error::Result;
use culprit_mssql::request_work::page_waits::capture::ActivityRequestSelector;
use culprit_mssql::request_work::participant::MssqlRequestFocus;
use culprit_protocol::{ActivityCondition, collector_fleet::DiagnosticAnalysisIssue};
use culprit_protocol::{CollectionStop, NativeReadContext};

impl ActivityFrameEvidence<'_> {
    /// The caller authenticates the frame first. Every eligible retained request is included; capacity policy
    /// may refuse the resulting request, but cannot silently replace the roster with a prefix or one trigger.
    pub fn page_wait_task_requests(&self) -> Result<Vec<ActivityRequestSelector>> {
        if !self.read_complete() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let mut requests = Vec::new();
        for row in self.rows() {
            let observation = row.observation;
            if !self.has_session_generation_authority(&observation.key.session)
                || observation.scope != ActivityScopeBasis::RequestDatabase
                || observation.key.request.is_none()
            {
                continue;
            }
            let Some(statement_identity) = &observation.statement_identity else { continue };
            if row.reference.is_none() {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
            requests.push(ActivityRequestSelector {
                key: observation.key.clone(),
                statement_identity: statement_identity.clone(),
            });
        }
        Ok(requests)
    }
}

impl DiagnosticEpisode {
    pub fn matches_page_wait_tasks_focus(&self, focus: &ActivityRequestFocus, context: &NativeReadContext) -> bool {
        focus.parent == self.first
            && self.matches_request_origin(focus)
            && focus.is_page_wait_tasks_focus(context)
            && matches!(self.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
    }

    /// Callers authenticate the original capture and use the selected source catalog to establish which next
    /// question exists. This pure relationship cannot grant native work or infer a coordinator's wait type.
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
            return Ok(DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity));
        };
        let Some(reference) = original.reference else {
            return Ok(DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity));
        };
        if *reference != self.first {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let Some(focus) = self.original_request_focus(frame.source(), original.observation, reference)? else {
            return Ok(DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity));
        };
        let context = frame.context();
        if !focus.is_page_wait_tasks_focus(context) {
            return Ok(DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity));
        }
        if !self.matches_page_wait_tasks_focus(&focus, context) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let original_requests = frame.page_wait_task_requests()?;
        Ok(DiagnosticFocusPlan::Ready(Box::new(DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageWaitTasks {
            focus: Box::new(focus),
            original_context: Box::new(context.clone()),
            original_requests,
        }))))
    }
}
