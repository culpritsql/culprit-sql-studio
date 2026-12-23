//! Settle an admitted question from its actual attempt. A later scheduling decision
//! cannot replace the result of a reader which is already collecting.
use super::{DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent, Result, invalid};
use crate::telemetry::{
    DiagnosticInvestigationEvent, DiagnosticInvestigationOutcome as Outcome, DiagnosticRevision, SourceReadStageState,
};
use culprit_protocol::{
    DiagnosticAnalysisStatus as Status, SourceWorkState,
    collector_fleet::{DiagnosticAnalysisIssue as Issue, DiagnosticAttemptReceipt},
    diagnostic_revision::{primary_investigation_progress, record_investigation_attempt},
};

impl DiagnosticInvestigationIntent {
    /// A recorded execution that has aged out cannot be collected again by retrying the same question.
    pub fn record_attempt(
        &self,
        attempt: Option<DiagnosticAttemptReceipt>,
        source_work: SourceWorkState,
        outcome: Outcome,
    ) -> Result<DiagnosticInvestigationEvent> {
        record_investigation_attempt(
            self,
            matches!(self.focus, DiagnosticFocus::RecordedExecution { .. }),
            attempt,
            source_work,
            outcome,
        )
    }
}

impl DiagnosticEpisode {
    /// A new attempt keeps its own history even if it leaves the primary analysis unchanged.
    pub fn record_investigation(
        &self,
        event: DiagnosticInvestigationEvent,
        at: &str,
    ) -> Result<Option<DiagnosticRevision>> {
        let next = match &event.intent.focus {
            DiagnosticFocus::SourceRead { focus } => {
                self.transition_source_read(focus, event.outcome.source_read_state())?
            }
            focus => {
                let mut next = self.clone();
                if self.source_reads.is_empty() && self.analysis.needs_work() {
                    (next.analysis, next.issue) = primary_investigation_progress(
                        matches!(focus, DiagnosticFocus::RecordedExecution { .. }),
                        &event.outcome,
                    );
                }
                next
            }
        };
        DiagnosticRevision::with_investigation(self, next, event, at)
    }

    pub fn defer_question(
        &self,
        question: &DiagnosticFocus,
        issue: Issue,
        at: &str,
    ) -> Result<Option<DiagnosticRevision>> {
        if !self.matches_focus(question) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let next = if let DiagnosticFocus::SourceRead { focus } = question {
            let stage = self.source_reads.get_focus(focus).ok_or_else(|| culprit_model::locate_error!(invalid()))?;
            if !stage.needs_admission() {
                return Ok(None);
            }
            self.transition_source_read(focus, SourceReadStageState::Deferred { issue })?
        } else {
            if !self.source_reads.is_empty() || !self.analysis.needs_work() {
                return Ok(None);
            }
            let mut next = self.clone();
            next.analysis = Status::Deferred;
            next.issue = Some(issue);
            next
        };
        DiagnosticRevision::between(Some(self), next, at)
    }

    /// The result arrived but can't be used. Another read would bring the same, so the question ends without an answer.
    pub fn leave_unanswered(
        &self,
        intent: &DiagnosticInvestigationIntent,
        at: &str,
    ) -> Result<Option<DiagnosticRevision>> {
        let issue = Issue::EvidenceUnavailable;
        let next = if let DiagnosticFocus::SourceRead { focus } = &intent.focus {
            if !self.source_reads.get_focus(focus).is_some_and(|stage| stage.needs_work()) {
                return Ok(None);
            }
            self.transition_source_read(focus, SourceReadStageState::Stopped { issue })?
        } else {
            if !self.source_reads.is_empty() || !self.analysis.needs_work() {
                return Ok(None);
            }
            let mut next = self.clone();
            next.analysis = Status::Unresolved;
            next.issue = Some(issue);
            next
        };
        let owner = intent.shared_owner.as_deref().map(|owner| [intent.focus.parent(), owner]);
        DiagnosticRevision::with_inputs(Some(self), next, at, owner.as_ref().map_or(&[], |inputs| &inputs[..]))
    }
}
