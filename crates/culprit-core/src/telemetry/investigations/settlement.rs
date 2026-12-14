//! Settle an admitted question from its actual attempt. A later scheduling decision
//! cannot replace the result of a reader which is already collecting.
use super::{DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent, Result, invalid};
use crate::telemetry::{
    DiagnosticInvestigationEvent, DiagnosticInvestigationOutcome as Outcome, DiagnosticRevision, SourceReadStageState,
};
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{
    DiagnosticAnalysisStatus as Status, SourceWorkState,
    collector_fleet::{DiagnosticAnalysisIssue as Issue, DiagnosticAttemptReceipt},
};

impl DiagnosticInvestigationIntent {
    /// A recorded execution that has aged out cannot be collected again by retrying the same question.
    pub fn record_attempt(
        &self,
        attempt: Option<DiagnosticAttemptReceipt>,
        source_work: SourceWorkState,
        outcome: Outcome,
    ) -> Result<DiagnosticInvestigationEvent> {
        let outcome = match (&self.focus, outcome) {
            (
                DiagnosticFocus::RecordedExecution { .. },
                Outcome::Stopped {
                    issue: Issue::SourceUnavailable { stopped: Some(CollectionStop::RetentionGap), .. },
                },
            ) => Outcome::Stopped { issue: Issue::NativeContextGone },
            (_, outcome) => outcome,
        };
        let event = DiagnosticInvestigationEvent { intent: Box::new(self.clone()), attempt, source_work, outcome };
        event.is_valid().then_some(event).ok_or_else(|| culprit_model::locate_error!(invalid()))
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
                    (next.analysis, next.issue) = primary_progress(focus, &event.outcome);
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
}

/// A retained execution is itself the answer. Other captures still need analysis of their original rows.
fn primary_progress(focus: &DiagnosticFocus, outcome: &Outcome) -> (Status, Option<Issue>) {
    match (focus, outcome) {
        (DiagnosticFocus::RecordedExecution { .. }, Outcome::Stopped { issue: Issue::NativeContextGone }) => {
            (Status::Unresolved, Some(Issue::NativeContextGone))
        }
        (DiagnosticFocus::RecordedExecution { .. }, Outcome::Captured { .. }) => (Status::Analyzed, None),
        (_, Outcome::Stopped { issue }) => (Status::Deferred, Some(issue.clone())),
        (_, Outcome::Admitted | Outcome::Captured { .. }) => (Status::Collecting, None),
    }
}
