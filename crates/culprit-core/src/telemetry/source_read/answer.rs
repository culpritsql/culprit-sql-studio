//! A closed answer preserves one source family's interpretation without a generic payload or second lifecycle.
use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadAnswer, SourceReadExecutionScope,
    SourceReadFocus, SourceReadQuestion, SourceReadStageState, invalid,
};
use crate::telemetry::{DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent};
use culprit_model::i18n::Message;
use culprit_protocol::DiagnosticCaptureRef;

pub(super) mod response;

impl SourceReadAnswer {
    pub fn is_valid(&self) -> bool {
        self.own().is_valid()
    }

    pub fn question(&self) -> SourceReadQuestion {
        SourceReadQuestion::answered(self)
    }

    pub fn basis(&self) -> &DiagnosticEvidenceRef {
        self.own().original().0
    }

    pub fn result(&self) -> &DiagnosticCaptureRef {
        self.own().result()
    }

    pub fn references(&self) -> std::vec::IntoIter<&DiagnosticEvidenceRef> {
        self.own().references().into_iter()
    }

    /// Reopened result metadata is authoritative even when the triggering record is unavailable.
    /// Use the native population state, independently of any gaps reading back the archive.
    pub(crate) fn retained_execution(
        &self,
        focus: &SourceReadFocus,
        source: &CollectionDescription,
    ) -> Result<Option<SourceReadExecutionScope>> {
        if !self.matches_focus(focus) {
            return Ok(None);
        }
        let read = self.own().response();
        crate::telemetry::SourceObservation::response_scope(source, focus, read.context, read.state)
    }

    pub fn matches_focus(&self, focus: &SourceReadFocus) -> bool {
        let answer = self.own();
        let (basis, context) = answer.original();
        self.question() == focus.question
            && basis == focus.basis.as_ref()
            && focus.is_valid()
            && self.is_valid()
            && context.target.same_resource(&focus.target)
            && focus
                .prerequisite
                .stored_request()
                .is_none_or(|request| request.matches_original_capture(basis, context))
            && self.belongs_to(&focus.prerequisite)
    }

    pub(crate) fn history_next_step(&self) -> Option<Message> {
        self.own().next_step()
    }

    pub(crate) fn history(&self) -> Vec<Message> {
        self.own().history()
    }
}

impl DiagnosticEpisode {
    /// One closed answer dispatcher serves offline analysis and the canonical journal recheck.
    pub fn complete_source_read_from_originals(
        &self,
        intent: &DiagnosticInvestigationIntent,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<Self> {
        let DiagnosticFocus::SourceRead { focus } = &intent.focus else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if !intent.matches_parent_record(original_source, original) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if !self.accepts_source_read_result(intent, source) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let answer = focus.answer_from_originals(original_source, original, source, capture, rows)?;
        self.transition_source_read(focus, SourceReadStageState::Answered { answer: Box::new(answer) })
    }
}

impl SourceReadFocus {
    /// Interpret a complete response under the recorded question. The caller authenticates
    /// storage for the trigger and response, preserving each retained candidate and ordinal.
    /// Verify the original, response scope and receipts before selecting any native reader.
    pub fn answer_from_originals(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<SourceReadAnswer> {
        let response = self.read_result(original_source, original, source, capture, rows)?;
        let originals = SourceReadOriginals { original_source, original: &original.record, response };
        let answer = self.question.answer(&self.prerequisite, originals);
        answer.unwrap_or_else(|| Err(culprit_model::locate_error!(invalid())))
    }
}

/// A verified parent and the exact result rows supplied to the selected native reader.
pub struct SourceReadOriginals<'a> {
    pub(super) original_source: &'a CollectionDescription,
    pub(super) original: &'a crate::telemetry::TelemetryRecord,
    pub(super) response: response::SourceReadResponse<'a>,
}
