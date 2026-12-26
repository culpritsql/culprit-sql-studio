//! A native lock symptom asks about its original request, not about whichever request later reuses its PID.
use super::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, CollectionStop, DiagnosticEvidenceRef,
    DiagnosticFocus, DiagnosticFocusPlan, Result,
};
use crate::telemetry::{ActivityFrameEvidence, DiagnosticEpisode, DiagnosticSignal, RecipeSelector};
use culprit_check_kit::incident_limit::Trouble;
use culprit_protocol::{
    NativeRecordIdentity,
    activity::AskedChain,
    collector_diagnostics::{PairedFocusRequirement, WholePoll},
    collector_fleet::MissingIdentity,
};

impl DiagnosticEpisode {
    pub fn matches_blocking_focus(&self, focus: &ActivityRequestFocus) -> bool {
        self.matches_request_origin(focus) && self.signal.asks_about_those_involved() && self.waits_like(focus)
    }

    /// Whether this request waits for what the incident is about.
    fn waits_like(&self, focus: &ActivityRequestFocus) -> bool {
        match self.signal.contended() {
            Some(contended) => focus.has_others_to_ask_about() && focus.original.waits_for(&contended),
            None => focus.is_blocking_focus(),
        }
    }

    /// What a question needs besides the row that it is about.
    pub fn paired_focus_requirement(&self, selector: &RecipeSelector) -> Option<PairedFocusRequirement<'_>> {
        self.page_focus_requirement().or_else(|| {
            let activity_evidence = match selector.whole_poll()? {
                WholePoll::First => &self.first,
                WholePoll::Latest => &self.latest,
            };
            Some(PairedFocusRequirement::OriginalPopulation { activity_evidence })
        })
    }

    /// Plans a question that needs every row of the poll that opened the incident, or saw it last.
    pub fn plan_original_population_focus(&self, frame: &ActivityFrameEvidence<'_>) -> Result<DiagnosticFocusPlan> {
        match self.signal {
            DiagnosticSignal::Activity { .. } => self.plan_page_wait_tasks_focus(frame),
            _ => self.plan_with_the_others(frame),
        }
    }

    /// The question also names the others of the chain, or those who wait for the same, because a server can still name
    /// their statements when they are gone.
    fn plan_with_the_others(&self, frame: &ActivityFrameEvidence<'_>) -> Result<DiagnosticFocusPlan> {
        let NativeRecordIdentity::Activity(key) = &self.latest.native_key else {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        };
        let seen = frame.row(key).filter(|seen| seen.reference == Some(&self.latest));
        let seen = seen.ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        let plan = self.plan_focus(frame.source(), seen.observation, &self.latest)?;
        let DiagnosticFocusPlan::Ready(mut question) = plan else { return Ok(plan) };
        let contended = self.signal.contended();
        let others = culprit_checks::blocking::rest_of_the_chain(&frame.into(), key, contended.as_ref());
        // A question about a lock also asks who has it. Any other would only bring the same texts again.
        let brings_more = matches!(self.signal, DiagnosticSignal::LockWait { .. });
        if brings_more || !self.has_every_text && self.answers.is_empty() {
            question.ask_about(others);
        }
        Ok(DiagnosticFocusPlan::Ready(question))
    }

    pub(super) fn plan_blocking_focus(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<DiagnosticFocusPlan> {
        if !self.owes_primary_analysis() || !self.signal.asks_about_those_involved() {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        // The server only counted those who wait, so there is nobody to ask about.
        if original.key.request.is_none() {
            return Ok(MissingIdentity::Wait.into());
        }
        let focus = match self.original_request_focus(source, original, reference)? {
            Ok(focus) => focus,
            Err(part) => return Ok(part.into()),
        };
        if !self.waits_like(&focus) {
            return Ok(MissingIdentity::Wait.into());
        }
        if !self.matches_blocking_focus(&focus) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(DiagnosticFocusPlan::Ready(Box::new(DiagnosticFocus::Blocking {
            focus: Box::new(focus),
            chain: AskedChain::default(),
        })))
    }
}
