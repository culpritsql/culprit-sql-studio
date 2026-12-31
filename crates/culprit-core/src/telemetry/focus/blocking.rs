//! A native lock symptom asks about its original request, not about whichever request later reuses its PID.
use super::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, CollectionStop, DiagnosticEvidenceRef,
    DiagnosticFocus, DiagnosticFocusPlan, Result,
};
use crate::telemetry::{ActivityFrameEvidence, DiagnosticEpisode, DiagnosticSignal};
use culprit_check_kit::incident_limit::Trouble;
use culprit_model::ActivityKey;
use culprit_protocol::{
    activity::{AskedChain, ChainMember},
    collector_fleet::MissingIdentity,
};

impl DiagnosticEpisode {
    /// The question who has the lock also brings the SQL of everybody in the chain, even after the wait. So the lookup of
    /// that SQL alone is for a server that hasn't answered the other one, because it may not or because it took too long.
    pub(super) fn needs_blocking_statements(&self) -> bool {
        matches!(self.signal, DiagnosticSignal::LockWait { .. })
            && !self.has_every_text
            && self.answers.is_empty()
            && !self.has_answer()
    }

    pub fn matches_blocking_focus(&self, focus: &ActivityRequestFocus) -> bool {
        self.matches_request_origin(focus)
            && (self.signal.asks_about_those_involved() && self.waits_like(focus)
                || self.has_its_statement_from_a_chain())
    }

    /// Whether this request waits for what the incident is about.
    fn waits_like(&self, focus: &ActivityRequestFocus) -> bool {
        match self.signal.contended() {
            Some(contended) => focus.has_others_to_ask_about() && focus.original.waits_for(&contended),
            None => focus.is_blocking_focus(),
        }
    }

    /// The question also names the others of the chain, or those who wait for the same, because a server can still name
    /// their statements when they are gone.
    pub(super) fn include_participants(
        &self,
        question: DiagnosticFocus,
        asked: &ActivityKey,
        poll: &ActivityFrameEvidence<'_>,
    ) -> Option<DiagnosticFocus> {
        // A question about a lock also asks who has it. Any other would only bring the same texts again.
        let brings_more = matches!(self.signal, DiagnosticSignal::LockWait { .. });
        if brings_more || !self.has_every_text && self.answers.is_empty() {
            let contended = self.signal.contended();
            let mut chain = culprit_checks::blocking::rest_of_the_chain(&poll.into(), asked, contended.as_ref());
            if let DiagnosticFocus::Blocking { focus, .. } = &question
                && !self.answers.is_empty()
            {
                let known = self
                    .answers
                    .iter()
                    .flat_map(|answer| &answer.adds)
                    .filter_map(|one| one.text_key.clone())
                    .collect();
                chain.skip_saved_texts(&ChainMember::of(&focus.original), &known);
            }
            return question.with_participants(chain);
        }
        Some(question)
    }

    pub(super) fn plan_blocking_focus(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<DiagnosticFocusPlan> {
        if !self.signal.asks_about_those_involved() {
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
