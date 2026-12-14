//! An intent binds its observed execution to the existing logical episode. A shared
//! resource may supply evidence only under that separately admitted owner.
use super::{DiagnosticCheckpoint, invalid};
use crate::telemetry::{
    CollectionDescription, DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent,
    DiagnosticInvestigationOutcome, DiagnosticReport, NativeDiagnosticReport,
};
use culprit_model::Result;
use culprit_protocol::{
    CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef,
    diagnostic_revision::{FocusIntent, FocusState, FocusedCheckpoint, FocusedEpisode},
};

impl From<NativeDiagnosticReport> for DiagnosticReport {
    fn from(report: NativeDiagnosticReport) -> Self {
        Self::Native(report)
    }
}

impl FocusedEpisode for DiagnosticEpisode {
    type Report = DiagnosticReport;

    fn focus_state(&mut self) -> FocusState<'_, DiagnosticReport> {
        FocusState {
            analysis: &mut self.analysis,
            issue: &mut self.issue,
            report: &mut self.report,
            lifecycle: &mut self.lifecycle,
            recovery: &mut self.recovery,
        }
    }
}

impl FocusIntent for DiagnosticInvestigationIntent {
    type Episode = DiagnosticEpisode;
    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }

    fn accepts_episode(&self, episode: &DiagnosticEpisode) -> bool {
        self.matches_episode(episode)
    }

    fn accepts_outcome(&self, episode: &DiagnosticEpisode, outcome: &DiagnosticInvestigationOutcome) -> bool {
        match &self.focus {
            DiagnosticFocus::SourceRead { focus } => {
                episode.source_reads.get_focus(focus).is_some_and(|stage| stage.records_outcome(outcome))
            }
            _ => true,
        }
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
    if input.source_scope_id != source.captured_range()?.scope_id
        || intent.is_some_and(|intent| !intent.matches_result_source(source))
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let logical_owner = match (&source.target, intent) {
        (CollectionTarget::Database(_), None) => &source.target,
        (CollectionTarget::Database(_), Some(intent)) if intent.focus.target().same_resource(&source.target) => {
            intent.focus.target()
        }
        (CollectionTarget::Shared(_), Some(intent)) if intent.shared_owner().is_some() => intent.focus.target(),
        _ => return Err(culprit_model::locate_error!(invalid())),
    };
    FocusedCheckpoint::admit(previous, input, logical_owner, analyzed_at, intent)
}
