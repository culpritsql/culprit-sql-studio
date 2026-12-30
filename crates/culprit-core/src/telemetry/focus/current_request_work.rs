//! An incident about one request can ask about its exact current native event, without inventing a new symptom.
use super::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, CollectionStop, DiagnosticEvidenceRef,
    DiagnosticFocus, DiagnosticFocusPlan, Result,
};
use crate::facts::RequestWorkRules;
use crate::telemetry::{DiagnosticEpisode, RequestFocusPolicy};
use culprit_model::ActivityScopeBasis;
use culprit_protocol::{activity::AskedChain, collector_fleet::MissingIdentity};

impl DiagnosticEpisode {
    pub fn matches_current_request_work_focus(&self, focus: &ActivityRequestFocus) -> bool {
        self.matches_request_origin(focus)
            && focus.is_current_request_work_focus()
            && focus.partition.member().is_some()
            && self.signal.asks_about_its_work()
    }

    /// Whether the read that finds who waits for whom brings the statement of its request.
    pub(super) fn has_its_statement_from_a_chain(&self) -> bool {
        let rules = RequestWorkRules::of(&self.scope.target.engine());
        self.signal.asks_about_its_work() && rules.is_some_and(RequestWorkRules::needs_the_statement_first)
    }

    /// Its statement says whether there is more to ask, so nothing else comes before it.
    pub(super) fn needs_its_statement(&self) -> bool {
        self.has_its_statement_from_a_chain() && self.answers.is_empty() && !self.has_answer()
    }

    /// Asks for the statement alone. Others may wait for this request, and that is another incident.
    pub(super) fn plan_its_statement(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<DiagnosticFocusPlan> {
        if !self.owes_primary_analysis() || !self.needs_its_statement() {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        let focus = match self.original_request_focus(source, original, reference)? {
            Ok(focus) => Box::new(focus),
            Err(part) => return Ok(part.into()),
        };
        let question = DiagnosticFocus::Blocking { focus, chain: AskedChain::default() };
        if !question.is_valid() || !self.matches_focus(&question) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(DiagnosticFocusPlan::Ready(Box::new(question)))
    }

    pub(super) fn plan_current_request_work_focus(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<DiagnosticFocusPlan> {
        if !self.owes_primary_analysis()
            || RequestWorkRules::of(&self.scope.target.engine()).is_none()
            || !self.signal.asks_about_its_work()
        {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        let focus = match self.original_request_focus(source, original, reference)? {
            Ok(focus) => focus,
            Err(part) => return Ok(part.into()),
        };
        // Without a start the question goes out only if the poll said that the server hides it.
        let hides_its_start = focus.epoch.is_none() && focus.partition.hidden_part() == Some(MissingIdentity::Epoch);
        if let Some(part) = focus.partition.missing_part().filter(|_| !hides_its_start) {
            return Ok(part.into());
        }
        if !focus.is_current_request_work_focus() {
            // The engine decides whether the database of the session is enough. Ask it about the same row.
            let mut known = focus;
            known.original.scope = ActivityScopeBasis::RequestDatabase;
            let database = known.is_current_request_work_focus();
            return Ok(if database { MissingIdentity::Database } else { MissingIdentity::Statement }.into());
        }
        if !self.matches_current_request_work_focus(&focus) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(DiagnosticFocusPlan::Ready(Box::new(DiagnosticFocus::CurrentRequestWork { focus: Box::new(focus) })))
    }
}
