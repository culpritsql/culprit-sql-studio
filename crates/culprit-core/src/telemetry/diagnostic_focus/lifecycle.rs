//! An intent binds its observed execution to the existing logical episode. A shared
//! resource may supply evidence only under that separately admitted owner.
use super::DiagnosticCheckpoint;
use crate::telemetry::{
    CollectionDescription, DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent,
    DiagnosticInvestigationOutcome,
};
use culprit_model::{Result, i18n::Message};
use culprit_protocol::{
    CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef,
    diagnostic_revision::{FocusIntent, FocusedCheckpoint},
};

impl FocusIntent for DiagnosticInvestigationIntent {
    type Episode = DiagnosticEpisode;
    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }

    fn target(&self) -> &CollectionTarget {
        self.focus.target()
    }

    fn accepts_episode(&self, episode: &DiagnosticEpisode) -> bool {
        self.matches_episode(episode)
    }

    fn accepts_outcome(&self, episode: &DiagnosticEpisode, outcome: &DiagnosticInvestigationOutcome) -> bool {
        match &self.focus {
            DiagnosticFocus::SourceRead { focus } => {
                episode.source_reads.get_focus(focus).is_some_and(|stage| stage.records_outcome(outcome))
            }
            DiagnosticFocus::RecordedExecution { .. } => outcome.captured().is_none() || episode.recorded_run.is_some(),
            _ => true,
        }
    }

    fn finding(&self, found: Option<u32>) -> Option<Message> {
        self.focus.finding(found)
    }

    fn recorded_recipe(&self) -> (&str, u32) {
        (self.qualification.recipe_id(), self.qualification.recipe_version())
    }

    fn shared_owner(&self) -> Option<&DiagnosticEvidenceRef> {
        self.shared_owner.as_deref()
    }
}

pub(super) fn focused_checkpoint<'a>(
    source: &CollectionDescription,
    input: &'a DiagnosticCaptureRef,
    previous: &'a DiagnosticCheckpoint,
    analyzed_at: &'a str,
    intent: Option<&'a DiagnosticInvestigationIntent>,
) -> Result<FocusedCheckpoint<'a, DiagnosticEpisode>> {
    FocusedCheckpoint::admit_source(
        previous,
        input,
        &source.target,
        &source.captured_range()?.scope_id,
        analyzed_at,
        intent,
        |intent| intent.matches_result_source(source),
    )
}
