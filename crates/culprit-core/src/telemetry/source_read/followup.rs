//! The recorded signal and the native question name one receipt. Resolving it
//! locates a candidate only. Admission still authenticates the complete export.
use super::{
    ActivityRequestFocus, CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus,
    SourceReadPrerequisite, SourceReadQuestion, invalid, stage::answered,
};
use crate::telemetry::DiagnosticEpisode;
use culprit_protocol::{own_followups::Nomination, source_read::FollowupOrigin};

/// The request that the general question asked about, if it was over by then. The answer has no row about it, only the
/// request as the poll had seen it.
fn gone_request(answer: &CollectionDescription) -> Option<&ActivityRequestFocus> {
    answer.observation.current_request_work_result()?.1.gone()
}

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
        found.map(|found| Self::nominated(question, found)).transpose()
    }

    /// The engine can still have a question about a request that is over. It asks it once in an incident.
    pub fn from_gone_request(
        question: SourceReadQuestion,
        episode: &DiagnosticEpisode,
        answer: &CollectionDescription,
    ) -> Result<Option<Self>> {
        if !episode.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let is_new = episode.has_question(question) && episode.source_reads.latest(question).is_none();
        let asked = gone_request(answer).filter(|asked| is_new && episode.matches_recorded_request_origin(asked));
        let Some(asked) = asked else { return Ok(None) };
        let found = question.from_asked(episode, asked)?;
        found.map(|found| Self::nominated(question, found)).transpose()
    }

    /// Whether it started from what this answer says about a request that is over.
    pub fn starts_from_gone_request(&self, answer: &CollectionDescription) -> bool {
        gone_request(answer).is_some_and(|asked| self.prerequisite.stored_request() == Some(asked))
    }

    fn nominated(question: SourceReadQuestion, found: Nomination<SourceReadPrerequisite>) -> Result<Self> {
        let focus = Self { basis: Box::new(found.basis), target: found.target, question, prerequisite: found.proof };
        focus.is_valid().then_some(focus).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
}
