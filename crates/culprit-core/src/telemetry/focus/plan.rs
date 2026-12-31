//! Reconstruct one bounded question from retained native evidence, independently of episode lifecycle.
use super::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, CollectionStop, DiagnosticEvidenceRef,
    DiagnosticFocus, EngineFocus, ObservationBounds, Result,
};
use crate::{
    facts::EngineFact,
    telemetry::{
        ActivityFrameEvidence, DiagnosticActivityRow, DiagnosticEpisode, DiagnosticScope, DiagnosticSignal,
        ExportedRecord, FocusedRecipeKind, RecipeSelector, TelemetryRecord,
    },
};
use culprit_model::{error::Error, error_detail::DeliveryProblem};
use culprit_protocol::{
    NativeRecordIdentity,
    collector_diagnostics::WholePoll,
    collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity},
    diagnostic_revision::{FocusPlan, RevisionEpisode},
    own_focus::FromLaterRow,
};

pub type DiagnosticFocusPlan = culprit_protocol::diagnostic_revision::FocusPlan<DiagnosticFocus>;

/// What the host loads before an incident can ask one of its general questions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuestionStart<'a> {
    /// The row alone, as a poll saw it.
    OneRow(&'a DiagnosticEvidenceRef),
    /// Every row of the poll that has this one.
    WholePoll(&'a DiagnosticEvidenceRef),
    /// The row of a later read, and the whole poll that this read was for. The read names that poll.
    LaterRow(&'a DiagnosticEvidenceRef),
    /// The row that opened the incident, about an execution that the server wrote down. The same can have failed again
    /// since, and that is another execution.
    Record(&'a DiagnosticEvidenceRef),
}

/// What the engine makes out of a row of a later read. The caller authenticates that read and the poll that it was for.
pub fn plan_from_later_row<Made>(
    source: &CollectionDescription,
    record: &TelemetryRecord,
    reference: &DiagnosticEvidenceRef,
    poll: &ActivityFrameEvidence<'_>,
) -> Result<FocusPlan<Made>>
where
    Made: FromLaterRow<CollectionDescription, ActivityObservation, EngineFact>,
{
    let row = source.later_row(reference, record).ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    if !source.observation.snapshot().is_some_and(|snapshot| reference.row_ordinal < snapshot.records) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    reference.validate_canonical_record(source, record)?;
    Made::from_later_row(&row, poll)
}

impl DiagnosticEpisode {
    /// The general questions that the incident still has, in the order in which they are asked.
    pub fn primary_questions(&self) -> Vec<RecipeSelector> {
        if let Some(selector) = self.signal.recorded_execution_selector() {
            return vec![selector];
        }
        let own = || EngineFocus::next(&self.scope.target.engine(), self);
        let questions = if self.signal.asks_about_those_involved() {
            // Who has the lock is gone with the wait. The SQL that the poll recorded can be looked up later as well.
            let recorded = if self.needs_blocking_statements() { own() } else { vec![] };
            [FocusedRecipeKind::Blocking].into_iter().chain(recorded).collect::<Vec<_>>()
        } else if self.signal.asks_about_its_work() {
            let statement = self.needs_its_statement().then_some(FocusedRecipeKind::Blocking);
            own().into_iter().chain(statement).chain([FocusedRecipeKind::CurrentRequestWork]).collect()
        } else {
            own()
        };
        questions.into_iter().map(RecipeSelector::Focused).collect()
    }

    /// A question about something that no poll shows, or one that follows from an answer, starts from that read. For any
    /// other, its recipe says how much of the poll it needs.
    pub fn question_start(&self, selector: &RecipeSelector) -> QuestionStart<'_> {
        if let Some(row) = self.signal.seen_by_read().map(|seen| seen.row).or_else(|| self.leads_on_from()) {
            return QuestionStart::LaterRow(row);
        }
        if self.signal.recorded_execution_selector().as_ref() == Some(selector) {
            return QuestionStart::Record(&self.first);
        }
        match selector.whole_poll() {
            Some(whole) => QuestionStart::WholePoll(self.row_in(whole)),
            None => QuestionStart::OneRow(&self.latest),
        }
    }

    fn row_in(&self, whole: WholePoll) -> &DiagnosticEvidenceRef {
        match whole {
            WholePoll::First => &self.first,
            WholePoll::Latest => &self.latest,
        }
    }

    /// Asked before anything else: an incident that owes no question needs no row, so a row that doesn't fit isn't an
    /// error.
    fn owes_first_question(&self) -> Result<bool> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(self.owes_primary_analysis())
    }

    /// Plan the general question about one request of a poll.
    pub fn plan_focus(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<DiagnosticFocusPlan> {
        if !self.owes_first_question()? {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        if self.signal.asks_about_those_involved() {
            return self.plan_blocking_focus(source, original, reference);
        }
        if self.signal.asks_about_its_work() {
            return self.plan_current_request_work_focus(source, original, reference);
        }
        self.plan_engine_question(source, original, reference, None)
    }

    /// Two questions can start from the very same poll. The selected recipe decides which one
    /// the provider may answer, even when both need the same request and all of its blockers.
    pub fn plan_from_poll(
        &self,
        selector: &RecipeSelector,
        poll: &ActivityFrameEvidence<'_>,
    ) -> Result<DiagnosticFocusPlan> {
        if !self.owes_first_question()? {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        let whole = selector.whole_poll().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let reference = self.row_in(whole);
        let NativeRecordIdentity::Activity(key) = &reference.native_key else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let Some(seen) = poll.row(key).filter(|seen| seen.reference.is_some()) else {
            return Ok(MissingIdentity::Original.into());
        };
        if seen.reference != Some(reference) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let asks_for_a_chain = matches!(selector, RecipeSelector::Focused(FocusedRecipeKind::Blocking));
        if asks_for_a_chain && self.signal.asks_about_its_work() {
            return self.plan_its_statement(poll.source(), seen.observation, reference);
        }
        let plan = if asks_for_a_chain {
            self.plan_blocking_focus(poll.source(), seen.observation, reference)?
        } else {
            self.plan_engine_question(poll.source(), seen.observation, reference, Some(poll))?
        };
        let DiagnosticFocusPlan::Ready(mut question) = plan else { return Ok(plan) };
        if question.selector() != *selector {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if whole == WholePoll::Latest {
            let Some(complete) = self.include_participants(*question, key, poll) else {
                return Ok(DiagnosticFocusPlan::NotRequired);
            };
            question = Box::new(complete);
        }
        Ok(DiagnosticFocusPlan::Ready(question))
    }

    fn plan_engine_question(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
        poll: Option<&ActivityFrameEvidence<'_>>,
    ) -> Result<DiagnosticFocusPlan> {
        let request = self.original_request_focus(source, original, reference)?;
        let engine = self.scope.target.engine();
        let plan = EngineFocus::about_request(&engine, self, request, original, poll)?;
        let plan = plan.bind(|question| DiagnosticFocus::Engine(*question));
        if let DiagnosticFocusPlan::Ready(question) = &plan
            && (!question.matches_parent(source, original, reference) || !self.matches_focus(question))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(plan)
    }

    /// Plan the question that starts from a row of a later read, see [`QuestionStart::LaterRow`]. Neither a newer poll
    /// nor another answer can take the place of the poll that this read was for.
    pub fn plan_from_later_row(
        &self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
        reference: &DiagnosticEvidenceRef,
        poll: &ActivityFrameEvidence<'_>,
    ) -> Result<DiagnosticFocusPlan> {
        if !self.owes_first_question()? {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        let plan = plan_from_later_row(source, record, reference, poll)?;
        if self.signal.seen_by_read().is_some_and(|seen| seen.row == reference) {
            return self.only_its_own(plan);
        }
        let answered = source.diagnostic_focus().filter(|answered| self.matches_focus(answered));
        let (Some(answered), true) = (answered, self.leads_on_from() == Some(reference)) else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        match (plan, answered.request()) {
            // This answer calls for no further question. The incident still owes the first one, on a server that is
            // admitted for it.
            (DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::Unsupported), Some(first)) => {
                self.plan_focus(poll.source(), &first.original, &first.parent)
            }
            (plan, _) => self.only_its_own(plan),
        }
    }

    fn only_its_own(&self, plan: DiagnosticFocusPlan) -> Result<DiagnosticFocusPlan> {
        match &plan {
            DiagnosticFocusPlan::Ready(question) if !self.matches_focus(question) => {
                Err(culprit_model::locate_error!(DeliveryProblem::Integrity.error()))
            }
            _ => Ok(plan),
        }
    }

    /// Whether a new incident belongs to the source that showed it, and to nothing else. One that no poll shows belongs
    /// to the poll that its read was for.
    pub fn verify_new_episode_scope(
        &self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
        reference: &DiagnosticEvidenceRef,
        poll: Option<&ActivityFrameEvidence<'_>>,
    ) -> Result<()> {
        let is_its_own = if self.signal.seen_by_read().is_some() {
            let poll = poll.ok_or_else(|| culprit_model::locate_error!(DeliveryProblem::Integrity.error()))?;
            let own = plan_from_later_row::<DiagnosticSignal>(source, record, reference, poll)?;
            self.is_valid()
                && matches!(own, FocusPlan::Ready(own) if *own == self.signal)
                && self.scope == poll.source().diagnostic_scope()?
        } else {
            source.gave_scope(&self.scope)?
        };
        if is_its_own { Ok(()) } else { Err(culprit_model::locate_error!(DeliveryProblem::Integrity.error())) }
    }

    /// One authenticated original row supplies the common request envelope; each native question adds its own
    /// supported identity/scope conditions. A current reader cannot fill a missing original generation or token.
    pub(in crate::telemetry) fn original_request_focus(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<std::result::Result<ActivityRequestFocus, MissingIdentity>> {
        DiagnosticActivityRow { reference, observation: original }.verify(source, &reference.capture_ref())?;
        self.request_from_verified_activity(source, original, reference)
    }

    /// The export includes independently supplied version, capture and row identifiers.
    /// Authenticate those with the row before using the same scope and participant checks.
    pub(in crate::telemetry) fn request_from_activity_export(
        &self,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<ActivityRequestFocus>> {
        let TelemetryRecord::Activity(observation) = &row.record else { return Ok(None) };
        reference.validate_export(source, row)?;
        Ok(self.request_from_verified_activity(source, observation, reference)?.ok())
    }

    fn request_from_verified_activity(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<std::result::Result<ActivityRequestFocus, MissingIdentity>> {
        if !self.history().is_known_in(&self.activity_scope_for_trigger(source, original)?) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        ActivityRequestFocus::from_original(source, original, reference)
    }

    pub(super) fn activity_scope_for_trigger(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
    ) -> Result<DiagnosticScope> {
        let native = source
            .observation
            .activity()
            .filter(|snapshot| snapshot.is_valid())
            .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if !self.can_be_shown_by(&original.key)
            || !ObservationBounds::new(self.first_seen_at.as_str(), self.last_seen_at.as_str())
                .is_some_and(|bounds| bounds.contains(&native.at))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        source.diagnostic_scope()
    }
}

pub(super) fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
