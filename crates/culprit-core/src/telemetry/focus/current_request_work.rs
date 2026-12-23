//! Existing long-running activity can ask about its exact current native event, without inventing a new symptom.
use super::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, CollectionStop, DiagnosticEvidenceRef,
    DiagnosticFocus, DiagnosticFocusPlan, Result,
};
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::{CurrentRequestWorkProfile, DiagnosticEpisode, DiagnosticSignal};
use culprit_model::ActivityScopeBasis;
use culprit_protocol::{ActivityCondition, collector_fleet::MissingIdentity};

impl DiagnosticEpisode {
    pub fn matches_current_request_work_focus(&self, focus: &ActivityRequestFocus) -> bool {
        self.matches_request_origin(focus)
            && focus.is_current_request_work_focus()
            && focus.partition.native_epoch().is_some()
            && matches!(self.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
    }

    pub(super) fn plan_current_request_work_focus(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<DiagnosticFocusPlan> {
        if !self.owes_primary_analysis()
            || !CurrentRequestWorkProfile::ALL.into_iter().any(|profile| profile.engine() == self.scope.target.engine())
            || !matches!(self.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
        {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        let focus = match self.original_request_focus(source, original, reference)? {
            Ok(focus) => focus,
            Err(part) => return Ok(part.into()),
        };
        if let Some(part) = focus.partition.missing_part() {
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
