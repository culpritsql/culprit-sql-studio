//! Settle an admitted question from its actual attempt. A later scheduling decision
//! cannot replace the result of a reader which is already collecting.
use super::{DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent, Result, SourceReadFocus, invalid};
use crate::telemetry::{
    DiagnosticInvestigationEvent, DiagnosticInvestigationOutcome as Outcome, DiagnosticRevision, SourceReadStageState,
};
use culprit_model::UtcInstant;
use culprit_protocol::{
    DiagnosticAnalysisStatus as Status, DiagnosticCaptureRef, DiagnosticLifecycle, SourceWorkState,
    collector_fleet::{DiagnosticAnalysisIssue as Issue, DiagnosticAttemptReceipt},
    diagnostic_revision::{
        NotFollowed, RevisionEpisode, UnseenEnd, primary_investigation_progress, record_investigation_attempt,
    },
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
    /// A preliminary attempt has its own receipt. Its refusal cannot close the main question.
    fn is_state_of(&self, question: &DiagnosticFocus) -> bool {
        !question.selector().is_preliminary() && self.states_general_question()
    }

    /// An incident that has only follow-ups shows nothing about a general question.
    fn states_general_question(&self) -> bool {
        self.source_reads.is_empty() || self.owes_primary_analysis()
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
                if let (DiagnosticFocus::RecordedExecution { .. }, Some(record)) = (focus, event.outcome.captured()) {
                    next.recorded_run.get_or_insert_with(|| record.clone());
                }
                if self.is_state_of(focus) && self.analysis.needs_work() {
                    (next.analysis, next.issue) = primary_investigation_progress(
                        matches!(focus, DiagnosticFocus::RecordedExecution { .. }),
                        &event.outcome,
                        self.issue.as_ref(),
                    );
                    let now = UtcInstant::parse(at).map_err(|_| culprit_model::locate_error!(invalid()))?;
                    if next.stops_waiting_for_room(&now) {
                        next.analysis = Status::Unresolved;
                    }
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
        if question.selector().is_preliminary() {
            return Ok(None);
        }
        let followup = if let DiagnosticFocus::SourceRead { focus } = question { Some(focus.as_ref()) } else { None };
        self.leave_unasked(followup, issue, at)
    }

    /// Nobody asks this question as things are, and the incident says why. None is its general question. Both stay
    /// open, because what keeps them from being asked can end.
    pub fn leave_unasked(
        &self,
        followup: Option<&SourceReadFocus>,
        issue: Issue,
        at: &str,
    ) -> Result<Option<DiagnosticRevision>> {
        let next = if let Some(focus) = followup {
            let stage = self.source_reads.get_focus(focus).ok_or_else(|| culprit_model::locate_error!(invalid()))?;
            // The attempt has recorded this refusal already, or the same load has been read again since.
            let is_recorded = match &stage.state {
                SourceReadStageState::Refused { issue: known } | SourceReadStageState::Deferred { issue: known } => {
                    issue.repeats(known)
                }
                _ => false,
            };
            if is_recorded || !stage.needs_admission() {
                return Ok(None);
            }
            self.transition_source_read(focus, SourceReadStageState::Deferred { issue })?
        } else {
            // What the answer lacked stays the reason until another question is really in the queue.
            let is_final = self.analysis.has_partial_answer() && issue != Issue::Queued;
            let is_recorded =
                self.analysis == Status::Deferred && self.issue.as_ref().is_some_and(|known| issue.repeats(known));
            if !self.states_general_question() || !self.analysis.needs_work() || is_final || is_recorded {
                return Ok(None);
            }
            let mut next = self.clone();
            next.analysis = Status::Deferred;
            next.issue = Some(issue);
            next
        };
        DiagnosticRevision::between(Some(self), next, at)
    }

    /// Its engine has nothing to ask: what opened the incident is the whole story. An answer that came before stays.
    pub fn close_general_question(&self, at: &str) -> Result<Option<DiagnosticRevision>> {
        if !self.states_general_question() || !self.analysis.needs_work() || self.analysis.has_partial_answer() {
            return Ok(None);
        }
        let mut next = self.clone();
        (next.analysis, next.issue) = (Status::Recorded, None);
        DiagnosticRevision::between(Some(self), next, at)
    }

    /// The result arrived but can't be used. Another read would bring the same, so the question ends without an answer.
    pub fn leave_unanswered(
        &self,
        intent: &DiagnosticInvestigationIntent,
        result: &DiagnosticCaptureRef,
        at: &str,
    ) -> Result<Option<DiagnosticRevision>> {
        let Some(next) = self.without_answer(intent, Issue::EvidenceUnavailable)? else { return Ok(None) };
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

    /// The answer breaks this rule and doesn't fit what the question was asked about, so this names neither of them. The
    /// incident goes on, and its question stays open, because another try may bring an answer that fits.
    pub fn drop_answer(
        &self,
        intent: &DiagnosticInvestigationIntent,
        rule: Option<String>,
        at: &str,
    ) -> Result<Option<DiagnosticRevision>> {
        let Some(next) = self.without_answer(intent, Issue::NotPlanned { rule })? else { return Ok(None) };
        DiagnosticRevision::with_inputs(Some(self), next, at, &[])
    }

    /// The archive lost what the question was asked about, so this names nothing that it can't show. An ongoing
    /// incident is uncertain until the next sample.
    pub fn lose_history(&self, intent: &DiagnosticInvestigationIntent, at: &str) -> Result<Option<DiagnosticRevision>> {
        let Some(mut next) = self.without_answer(intent, Issue::EvidenceUnavailable)? else { return Ok(None) };
        if next.lifecycle == DiagnosticLifecycle::Active {
            next.lifecycle = DiagnosticLifecycle::Uncertain;
        }
        DiagnosticRevision::with_inputs(Some(self), next, at, &[])
    }

    /// Nobody reads its database any more, or nobody waits for its end any more, so nobody can say what became of the
    /// trouble. None if there is nothing left to end. A question that is being read right now keeps its place, and the
    /// next call ends it if it got no answer.
    pub fn stop_observing(&self, at: &str) -> Result<Option<DiagnosticRevision>> {
        let mut next = self.clone();
        let why = if self.is_unseen_for_long() {
            Issue::NativeContextGone
        } else {
            Issue::SourceUnavailable { code: None, stopped: None }
        };
        next.history_mut().stop_observing(self.states_general_question(), &why)?;
        DiagnosticRevision::between(Some(self), next, at)
    }

    /// Nobody has read its server since then, because another one answers for the database, and nothing proves that
    /// this one took over. None if there is nothing left to end.
    pub fn lose_server(&self, since: &UtcInstant, at: &UtcInstant) -> Result<Option<DiagnosticRevision>> {
        let mut next = self.clone();
        let asks = self.states_general_question();
        next.history_mut().lose_server(asks, &Issue::NativeContextGone, (since, at))?;
        DiagnosticRevision::between(Some(self), next, at.as_str())
    }

    /// No read has shown its trouble for long, and none could show that it's over. It is still open.
    pub fn is_unseen_for_long(&self) -> bool {
        !self.lifecycle.has_ended() && self.unseen_end.as_ref().is_some_and(|unseen| unseen.until.is_some())
    }

    /// The last samples broke this rule when they said something about it, so nobody follows it any more. None if there
    /// is nothing left to end.
    pub fn stop_following(&self, rule: Option<String>, at: &UtcInstant) -> Result<Option<DiagnosticRevision>> {
        let mut next = self.clone();
        let ended = NotFollowed { rule, since: at.clone() };
        next.history_mut().stop_following(self.states_general_question(), ended)?;
        DiagnosticRevision::between(Some(self), next, at.as_str())
    }

    /// Whether this revision says nothing but that nobody reads the database or the server, or that nobody follows the
    /// incident any more. No sample has to show that.
    pub fn ends_without_proof_with(&self, revision: &DiagnosticRevision) -> bool {
        let (at, next) = (&revision.analyzed_at, &revision.episode);
        let unread_since = next.unseen_end.as_ref().and_then(UnseenEnd::server_unread_since);
        let ended = match (&self.not_followed, &next.not_followed, unread_since) {
            (None, Some(ended), _) => self.stop_following(ended.rule.clone(), at),
            (_, _, Some(since)) => self.lose_server(since, at),
            _ => self.stop_observing(at.as_str()),
        };
        ended.is_ok_and(|ended| ended.as_ref() == Some(revision))
    }

    /// None when the question has ended before.
    fn without_answer(&self, intent: &DiagnosticInvestigationIntent, issue: Issue) -> Result<Option<Self>> {
        let stays_open = issue.may_be_asked_again();
        if let DiagnosticFocus::SourceRead { focus } = &intent.focus {
            let state = if stays_open {
                SourceReadStageState::Refused { issue }
            } else {
                SourceReadStageState::Stopped { issue }
            };
            let is_open = self.source_reads.get_focus(focus).is_some_and(|stage| stage.needs_work());
            return is_open.then(|| self.transition_source_read(focus, state)).transpose();
        }
        if !self.is_state_of(&intent.focus) || !self.analysis.needs_work() {
            return Ok(None);
        }
        let mut next = self.clone();
        next.analysis = if stays_open { Status::Deferred } else { Status::Unresolved };
        next.issue = Some(issue);
        Ok(Some(next))
    }
}
