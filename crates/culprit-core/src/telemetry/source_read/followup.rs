//! The recorded signal and the native question name one receipt. Resolving it
//! locates a candidate only. Admission still authenticates the complete export.
use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus, SourceReadQuestion, invalid,
    stage::answered,
};
use crate::telemetry::DiagnosticEpisode;
use culprit_protocol::source_read::FollowupOrigin;

impl DiagnosticEpisode {
    /// A sparse input can omit the selected row. A different ordinal or an unrelated
    /// activity from the same observation cannot replace it.
    pub fn followup_reference(&self, question: SourceReadQuestion) -> Option<&DiagnosticEvidenceRef> {
        self.followup(question).map(|(_, reference)| reference)
    }

    fn followup(&self, question: SourceReadQuestion) -> Option<(FollowupOrigin<'_>, &DiagnosticEvidenceRef)> {
        let origin = self.has_question(question).then(|| question.origin(self))??;
        Some((origin, self.read_progress().followup_receipt(question, origin)?))
    }
}

impl SourceReadFocus {
    pub fn from_followup_input(
        question: SourceReadQuestion,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<Self>> {
        if !episode.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let Some((origin, expected)) = episode.followup(question) else { return Ok(None) };
        if reference != expected {
            return Ok(None);
        }
        let row = (reference, row);
        let found = match origin {
            FollowupOrigin::Continuation => {
                question.continues(&answered(&episode.source_reads), episode, source, row)?
            }
            FollowupOrigin::First | FollowupOrigin::Report(_) => question.from_input(origin, episode, source, row)?,
        };
        let Some(found) = found else { return Ok(None) };
        let focus = Self { basis: Box::new(found.basis), target: found.target, question, prerequisite: found.proof };
        focus.is_valid().then_some(Some(focus)).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
}
