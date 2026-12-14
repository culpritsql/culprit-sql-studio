//! A native recovery question preserves the affected original and a separately acquired local-secondary point.
#[cfg(test)]
export_bindings!(ReadableSecondaryRecoveryAnswer,);

use super::{
    ActivityRequestFocus, CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus,
    SourceReadPrerequisite, SourceReadQuestion, invalid,
};
use crate::telemetry::DiagnosticEpisode;
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::source_read::answer::response::SourceReadResponse;
pub use culprit_protocol::secondary_recovery::ReadableSecondaryRecoveryAnswer;

impl SourceReadFocus {
    pub(super) fn from_readable_secondary(
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<Self>> {
        let Some(request) = episode.request_from_activity_export(source, reference, row)? else { return Ok(None) };
        if !request.is_readable_secondary_recovery_focus() {
            return Ok(None);
        }
        let focus = Self {
            basis: Box::new(reference.clone()),
            target: source.target.clone(),
            question: SourceReadQuestion::ReadableSecondaryRecovery,
            prerequisite: SourceReadPrerequisite::ObservedReadableSecondaryReader { request: Box::new(request) },
        };
        Ok(Some(focus))
    }
    pub fn readable_secondary_request(&self) -> Option<&ActivityRequestFocus> {
        match &self.prerequisite {
            SourceReadPrerequisite::ObservedReadableSecondaryReader { request }
                if self.question == SourceReadQuestion::ReadableSecondaryRecovery && self.is_valid() =>
            {
                Some(request)
            }
            _ => None,
        }
    }
}

pub(crate) fn recovery_answer_is_valid(answer: &ReadableSecondaryRecoveryAnswer) -> bool {
    answer.is_valid_for(crate::telemetry::supports_readable_secondary_recovery)
}

pub(crate) fn recovery_answer_matches_observation(
    answer: &ReadableSecondaryRecoveryAnswer,
    row: &crate::Observation,
) -> bool {
    row.body.engine_fact().is_some_and(|fact| fact.matches_readable_secondary_recovery_answer(answer))
}

impl SourceReadResponse<'_> {
    pub(in crate::telemetry::source_read) fn matches_readable_secondary_recovery(
        self,
        answer: &ReadableSecondaryRecoveryAnswer,
        focus: &SourceReadFocus,
    ) -> Result<bool> {
        if self.rows.missing_singleton() {
            return Ok(answer.observation.is_some());
        }
        Ok(self.readable_secondary_recovery_answer(focus)? == *answer)
    }

    pub(in crate::telemetry::source_read) fn readable_secondary_recovery_answer(
        self,
        focus: &SourceReadFocus,
    ) -> Result<ReadableSecondaryRecoveryAnswer> {
        let request = focus.readable_secondary_request().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let observation = match self.optional_point()? {
            Some((receipt, point)) => {
                let crate::ObservationBody::Engine(fact) = &point.body else {
                    return Err(culprit_model::locate_error!(invalid()));
                };
                if !fact.fits_readable_secondary_recovery_request(request, self.rows.source()) {
                    return Err(culprit_model::locate_error!(invalid()));
                }
                Some(receipt.clone())
            }
            None => None,
        };
        let read = self.receipts;
        let answer = ReadableSecondaryRecoveryAnswer {
            basis: read.basis,
            basis_context: read.basis_context,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
            observation,
        };
        if !recovery_answer_is_valid(&answer) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(answer)
    }
}
