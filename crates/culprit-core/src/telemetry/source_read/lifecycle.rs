//! Each question retains its own answer while the episode keeps one original identity.
use super::{
    CollectionDescription, ExportedRecord, Result, SourceReadAnswer, SourceReadExecutionScope, SourceReadFocus,
    SourceReadQuestion, SourceReadStage, SourceReadStageState, invalid,
};
use crate::telemetry::{
    DiagnosticEpisode, DiagnosticFocus, DiagnosticFocusPlan, DiagnosticInvestigationIntent, DiagnosticSignal,
};
use culprit_check_kit::own_signals::{GeneralQuestion, OwnSignal};
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::own_followups::{FollowupIncident, StartsFrom};
use culprit_protocol::source_read::{EpisodeQuestion, ReadProgress};
use culprit_protocol::{
    ActivityCondition,
    collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity},
};

impl DiagnosticEpisode {
    /// Return this question's immutable enrolled focus, or the one original prerequisite that can nominate it.
    /// Authentication and native safety admission remain separate mandatory owners.
    pub fn source_read_focus(&self, question: SourceReadQuestion) -> Result<Option<SourceReadFocus>> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(self.enrolled_or_nominated(question))
    }

    /// Whether the engine of the incident names this question among those that it has about such a trouble. About a trouble
    /// of its own, the question itself says it. A whole server isn't asked what only one of its databases can answer.
    pub(in crate::telemetry) fn has_question(&self, question: SourceReadQuestion) -> bool {
        SourceReadExecutionScope::supports_target(question, &self.scope.target)
            && self.cause().is_none_or(|cause| question.is_asked_about(&cause))
    }

    fn enrolled_or_nominated(&self, question: SourceReadQuestion) -> Option<SourceReadFocus> {
        if let Some(stage) = self.source_reads.latest(question) {
            return Some(stage.focus.clone());
        }
        let prerequisite = self.has_question(question).then(|| question.nominate(self))??;
        let latest = prerequisite.own().starts_from() == StartsFrom::Latest;
        Some(SourceReadFocus {
            basis: Box::new(if latest { self.latest.clone() } else { self.first.clone() }),
            target: self.scope.target.clone(),
            question,
            prerequisite,
        })
    }

    pub(super) fn read_progress(&self) -> ReadProgress<'_, SourceReadFocus, SourceReadAnswer> {
        let question = match &self.signal {
            signal if signal.has_primary_question() => EpisodeQuestion::Primary,
            _ => EpisodeQuestion::Observation,
        };
        ReadProgress { question, episode: self }
    }

    pub(in crate::telemetry) fn owes_primary_analysis(&self) -> bool {
        self.read_progress().owes_primary_analysis()
    }

    pub fn has_owed_question(&self) -> bool {
        self.read_progress().has_owed_question()
    }

    /// One terminal sibling never changes another question's owed work.
    pub fn needs_question(&self, focus: &DiagnosticFocus) -> bool {
        self.matches_focus(focus)
            && match focus {
                DiagnosticFocus::SourceRead { focus } => self.read_progress().needs_question(focus),
                _ => self.owes_primary_analysis(),
            }
    }
    /// The scheduler and both planning paths must agree before reading or reserving native work.
    pub fn source_read_needs_admission(&self, focus: &SourceReadFocus) -> Result<bool> {
        if !self.is_valid() || !focus.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(self.read_progress().needs_admission(focus))
    }

    /// Reuse the exact caller-authenticated original receipt for this selected question.
    pub fn plan_source_read_focus(
        &self,
        focus: &SourceReadFocus,
        source: &CollectionDescription,
        row: &ExportedRecord,
    ) -> Result<DiagnosticFocusPlan> {
        if !self.source_read_needs_admission(focus)? {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        let context = source.source_read_context()?;
        let Ok(execution) = SourceReadExecutionScope::from_context(focus.question, &context) else {
            return Ok(DiagnosticFocusPlan::Unavailable(SourceReadExecutionScope::refusal(focus.question, &context)));
        };
        self.plan_admissible_read(focus, source, row, &execution)
    }
    /// Current native execution is independent of the original focus and the state of every sibling.
    pub fn plan_source_read_for_execution(
        &self,
        focus: &SourceReadFocus,
        source: &CollectionDescription,
        row: &ExportedRecord,
        execution: &SourceReadExecutionScope,
    ) -> Result<DiagnosticFocusPlan> {
        if !self.source_read_needs_admission(focus)? {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        self.plan_admissible_read(focus, source, row, execution)
    }

    fn plan_admissible_read(
        &self,
        focus: &SourceReadFocus,
        source: &CollectionDescription,
        row: &ExportedRecord,
        execution: &SourceReadExecutionScope,
    ) -> Result<DiagnosticFocusPlan> {
        if self.enrolled_or_nominated(focus.question).as_ref() != Some(focus) {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        focus.basis.validate_canonical_record(source, &row.record)?;
        if !focus.matches_basis(source, row, execution) {
            return Ok(DiagnosticFocusPlan::Unavailable(Self::unmatched_read(focus, source, execution)));
        }
        Ok(DiagnosticFocusPlan::Ready(Box::new(DiagnosticFocus::SourceRead { focus: Box::new(focus.clone()) })))
    }

    fn unmatched_read(
        focus: &SourceReadFocus,
        source: &CollectionDescription,
        execution: &SourceReadExecutionScope,
    ) -> DiagnosticAnalysisIssue {
        let original = DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Original };
        let Ok(context) = source.source_read_context() else { return original };
        if SourceReadExecutionScope::from_context(focus.question, &context).is_err() {
            return SourceReadExecutionScope::refusal(focus.question, &context);
        }
        if execution.matches_original_context(&context) { original } else { DiagnosticAnalysisIssue::SourceChanged }
    }

    pub fn enroll_source_read(&self, focus: SourceReadFocus) -> Result<Self> {
        if !self.is_valid() || !self.read_progress().qualifies_for_enrollment(&focus) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let stage = SourceReadStage::new(focus, SourceReadStageState::Pending);
        let mut next = self.clone();
        next.source_reads.enroll(stage, self.lifecycle)?;
        if !next.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(next)
    }

    pub fn transition_source_read(&self, focus: &SourceReadFocus, state: SourceReadStageState) -> Result<Self> {
        if !self.is_valid() || !self.read_progress().context_permits(focus, &state) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let mut next = self.clone();
        next.source_reads.transition(focus, state, self.lifecycle)?;
        if !next.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(next)
    }
    /// This incident with what the same question found out for another one. None if that answers nothing here.
    pub fn answered_by(&self, other: &Self) -> Result<Option<Self>> {
        if self.id == other.id || !self.scope.same_scope(&other.scope) || !other.is_valid() {
            return Ok(None);
        }
        let Some(source_reads) = self.source_reads.answered_by(&other.source_reads, self.lifecycle) else {
            return Ok(None);
        };
        let mut next = self.clone();
        next.source_reads = source_reads;
        if !next.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(Some(next))
    }
    /// Since `before`, nothing changed but what was asked and answered. The step of a question names its own event.
    pub fn only_changed_questions(&self, before: &Self) -> bool {
        let mut others = self.clone();
        (others.source_reads, others.revision) = (before.source_reads.clone(), before.revision);
        others.told.clone_from(&before.told);
        others.investigation_event.clone_from(&before.investigation_event);
        others == *before
    }
    /// Since `before`, this incident got nothing but answers that other ones had asked for.
    pub fn only_took_over_answers(&self, before: &Self) -> bool {
        let known = |stage: &SourceReadStage| before.source_reads.get_focus(&stage.focus) == Some(stage);
        self.only_changed_questions(before)
            && self.investigation_event == before.investigation_event
            && self.source_reads.iter().all(|stage| stage.asked_as.is_some() || known(stage))
    }
    /// Completion is allowed only for a matching, still-owed question on a valid episode.
    pub(super) fn accepts_source_read_result(
        &self,
        intent: &DiagnosticInvestigationIntent,
        source: &CollectionDescription,
    ) -> bool {
        intent.matches_episode(self) && self.needs_question(&intent.focus) && intent.matches_result_source(source)
    }

    #[cfg(test)]
    pub(super) fn recover_source_read_stages(&self) -> Result<Self> {
        culprit_protocol::diagnostic_revision::RevisionEpisode::settle_recovery(self.clone())
    }

    pub fn source_read_capture(&self, question: SourceReadQuestion) -> Option<&DiagnosticCaptureRef> {
        self.source_reads.get(question).and_then(SourceReadStage::result)
    }
    pub fn source_read_captures(&self) -> impl Iterator<Item = &DiagnosticCaptureRef> {
        self.source_reads.iter().filter_map(SourceReadStage::result)
    }
    pub fn accepts_source_read_transition(&self, next: &Self) -> bool {
        self.read_progress().accepts_transition(&next.read_progress())
    }
}

impl DiagnosticSignal {
    /// Native follow-ups for these original signals interpret the episode's primary report.
    /// Other signals own only their explicit child questions, even while their aggregate status is pending.
    fn has_primary_question(&self) -> bool {
        self.recorded_execution_selector().is_some() || self.general_question() != GeneralQuestion::Nothing
    }

    /// Whether the row in which a poll saw the request is enough to plan the general question of its case.
    pub fn asks_about_its_request(&self) -> bool {
        match self.general_question() {
            GeneralQuestion::AboutTheRequest
            | GeneralQuestion::AboutTheRequestAndOthers
            | GeneralQuestion::AboutThoseInvolved => true,
            GeneralQuestion::AboutItsEvidence | GeneralQuestion::Nothing => false,
        }
    }

    /// Whether its general question also names the others, so their statements belong to the incident.
    pub fn asks_about_others(&self) -> bool {
        matches!(
            self.general_question(),
            GeneralQuestion::AboutTheRequestAndOthers | GeneralQuestion::AboutThoseInvolved
        )
    }

    /// Whether its general question is the one about those who take part, which all engines share.
    pub fn asks_about_those_involved(&self) -> bool {
        self.general_question() == GeneralQuestion::AboutThoseInvolved
    }

    /// Whether its general question is the one about the request's own statement and work, which all engines share.
    pub fn asks_about_its_work(&self) -> bool {
        self.general_question() == GeneralQuestion::AboutTheRequest
    }

    fn general_question(&self) -> GeneralQuestion {
        match self {
            Self::LockWait { .. } => GeneralQuestion::AboutThoseInvolved,
            // No poll has the statement of a request. Without it nobody knows whose result the client left.
            Self::Activity { condition: ActivityCondition::LongRunning, .. } | Self::ClientResultOutput { .. } => {
                GeneralQuestion::AboutTheRequest
            }
            Self::Engine(signal) => signal.general_question(),
            Self::OriginalObservation { .. } | Self::Activity { .. } => GeneralQuestion::Nothing,
        }
    }
}
