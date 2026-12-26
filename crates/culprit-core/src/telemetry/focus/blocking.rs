//! A native lock symptom asks about its original request, not about whichever request later reuses its PID.
use super::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, CollectionStop, DiagnosticEvidenceRef,
    DiagnosticFocus, DiagnosticFocusPlan, Result,
};
use crate::telemetry::{ActivityFrameEvidence, DiagnosticEpisode, DiagnosticSignal};
use culprit_check_kit::incident_limit::Trouble;
use culprit_model::ActivityKey;
use culprit_protocol::{activity::AskedChain, collector_fleet::MissingIdentity};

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

    /// The question also names the others of the chain, or those who wait for the same, because a server can still name
    /// their statements when they are gone.
    pub(super) fn name_the_others(
        &self,
        question: &mut DiagnosticFocus,
        asked: &ActivityKey,
        poll: &ActivityFrameEvidence<'_>,
    ) {
        // A question about a lock also asks who has it. Any other would only bring the same texts again.
        let brings_more = matches!(self.signal, DiagnosticSignal::LockWait { .. });
        if brings_more || !self.has_every_text && self.answers.is_empty() {
            let contended = self.signal.contended();
            question.ask_about(culprit_checks::blocking::rest_of_the_chain(&poll.into(), asked, contended.as_ref()));
        }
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
