//! Settle an admitted question from its actual attempt. A later scheduling decision
//! cannot replace the result of a reader which is already collecting.
use super::{DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent, Result, invalid};
use crate::telemetry::{
    DiagnosticInvestigationEvent, DiagnosticInvestigationOutcome as Outcome, DiagnosticRevision, SourceReadStageState,
};
use culprit_protocol::{
    DiagnosticAnalysisStatus as Status, DiagnosticCaptureRef, DiagnosticLifecycle, SourceWorkState,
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
    /// Whether the incident's own state tells how this question goes. The tasks of a whole poll are asked about beside
    /// the general question, so neither their refusal nor their answer may close it.
    fn is_state_of(&self, question: &DiagnosticFocus) -> bool {
        self.source_reads.is_empty() && question.population_participant().is_none()
    }

    /// A new attempt keeps its own history even if it leaves the primary analysis unchanged.
    pub fn record_investigation(
        &self,
        event: DiagnosticInvestigationEvent,
        at: &str,
    ) -> Result<Option<DiagnosticRevision>> {
        let next = match &event.intent.focus {
            DiagnosticFocus::SourceRead { focus } => {
                let state = event.outcome.source_read_state().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
                self.transition_source_read(focus, state)?
            }
            focus => {
                let mut next = self.clone();
                if self.is_state_of(focus) && self.analysis.needs_work() {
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
            // The attempt has recorded this refusal already.
            let is_recorded = matches!(&stage.state, SourceReadStageState::Refused { issue: known } if *known == issue);
            if is_recorded || !stage.needs_admission() {
                return Ok(None);
            }
            self.transition_source_read(focus, SourceReadStageState::Deferred { issue })?
        } else {
            if !self.is_state_of(question) || !self.analysis.needs_work() {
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
        result: &DiagnosticCaptureRef,
        at: &str,
    ) -> Result<Option<DiagnosticRevision>> {
        let Some(next) = self.without_answer(intent)? else { return Ok(None) };
        if matches!(intent.focus, DiagnosticFocus::SourceRead { .. }) {
            let attempt = DiagnosticAttemptReceipt {
                capture: result.capture.clone(),
                manifest_sha256: Some(result.manifest_sha256.clone()),
            };
            let outcome = Outcome::Stopped { issue: Issue::EvidenceUnavailable };
            let event = intent.record_attempt(Some(attempt), SourceWorkState::Quiescent, outcome)?;
            return DiagnosticRevision::with_investigation(self, next, event, at);
        }
        let owner = intent.shared_owner.as_deref().map(|owner| [intent.focus.parent(), owner]);
        DiagnosticRevision::with_inputs(Some(self), next, at, owner.as_ref().map_or(&[], |inputs| &inputs[..]))
    }

    /// The archive lost what the question was asked about, so this names nothing that it can't show. An ongoing
    /// incident is uncertain until the next sample.
    pub fn lose_history(&self, intent: &DiagnosticInvestigationIntent, at: &str) -> Result<Option<DiagnosticRevision>> {
        let Some(mut next) = self.without_answer(intent)? else { return Ok(None) };
        if next.lifecycle == DiagnosticLifecycle::Active {
            next.lifecycle = DiagnosticLifecycle::Uncertain;
        }
        DiagnosticRevision::with_inputs(Some(self), next, at, &[])
    }

    /// None when the question has ended before.
    fn without_answer(&self, intent: &DiagnosticInvestigationIntent) -> Result<Option<Self>> {
        let issue = Issue::EvidenceUnavailable;
        if let DiagnosticFocus::SourceRead { focus } = &intent.focus {
            return self
                .source_reads
                .get_focus(focus)
                .filter(|stage| stage.needs_work())
                .map(|_| self.transition_source_read(focus, SourceReadStageState::Stopped { issue }))
                .transpose();
        }
        if !self.is_state_of(&intent.focus) || !self.analysis.needs_work() {
            return Ok(None);
        }
        let mut next = self.clone();
        (next.analysis, next.issue) = (Status::Unresolved, Some(issue));
        Ok(Some(next))
    }
}
