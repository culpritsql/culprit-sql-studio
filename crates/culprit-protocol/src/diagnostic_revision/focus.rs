//! One focused capture can revise several eligible episodes. Admission binds the logical
//! checkpoint owner before any decision can alter the retained history.
use super::{DiagnosticRevision, FocusResult, FocusedEpisode, RevisionEpisode, RevisionEvent};
use crate::{
    CheckpointEpisode, CollectionTarget, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEvidenceRef,
    invalid_page,
};
use culprit_model::Result;

pub trait FocusIntent<Episode> {
    fn accepts_episode(&self, episode: &Episode) -> bool;
    fn shared_owner(&self) -> Option<&DiagnosticEvidenceRef>;
}

pub struct DiagnosticFocusUpdate<Episode, Event> {
    pub revisions: Vec<DiagnosticRevision<Episode, Event>>,
    pub checkpoint: DiagnosticCheckpoint<Episode>,
}

pub struct FocusedCheckpoint<'a, Episode, Intent> {
    previous: &'a DiagnosticCheckpoint<Episode>,
    input: &'a DiagnosticCaptureRef,
    analyzed_at: &'a str,
    intent: Option<&'a Intent>,
}

impl<'a, Episode: CheckpointEpisode + Clone, Intent: FocusIntent<Episode>> FocusedCheckpoint<'a, Episode, Intent> {
    pub fn admit(
        previous: &'a DiagnosticCheckpoint<Episode>,
        input: &'a DiagnosticCaptureRef,
        logical_owner: &CollectionTarget,
        analyzed_at: &'a str,
        intent: Option<&'a Intent>,
    ) -> Result<Self> {
        if !input.is_valid()
            || !previous.is_valid()
            || previous.target.telemetry_id()? != logical_owner.telemetry_id()?
        {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(Self { previous, input, analyzed_at, intent })
    }

    pub fn apply<'r, Event, Report>(
        self,
        originals: impl IntoIterator<Item = &'r DiagnosticEvidenceRef>,
        eligible: impl Fn(&Episode) -> bool,
        analyze: impl Fn(&Episode) -> Result<FocusResult<Report>>,
    ) -> Result<DiagnosticFocusUpdate<Episode, Event>>
    where
        'a: 'r,
        Episode: RevisionEpisode<Event> + FocusedEpisode,
        Episode::Report: From<Report>,
        Event: RevisionEvent<Episode>,
    {
        let mut inputs = originals.into_iter().take(Episode::MAX_INPUTS.saturating_add(1)).collect::<Vec<_>>();
        if self.previous.controller_version != Episode::CONTROLLER_VERSION || inputs.len() > Episode::MAX_INPUTS {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        if let Some(owner) = self.intent.and_then(FocusIntent::shared_owner) {
            inputs.push(owner);
        }
        let mut revisions = Vec::new();
        let mut episodes = Vec::with_capacity(self.previous.episodes.len());
        for before in &self.previous.episodes {
            let mut next = before.clone();
            if !eligible(before) || self.intent.is_some_and(|intent| !intent.accepts_episode(before)) {
                episodes.push(next);
                continue;
            }
            analyze(before)?.install(next.focus_state(), self.input);
            let Some(revision) = DiagnosticRevision::with_inputs(Some(before), next, self.analyzed_at, &inputs)? else {
                episodes.push(before.clone());
                continue;
            };
            // The revision has validated the successor independently of retention.
            if revision.episode.checkpoint_identity().is_some() {
                episodes.push(revision.episode.clone());
            }
            revisions.push(revision);
        }
        let checkpoint = DiagnosticCheckpoint {
            controller_version: self.previous.controller_version,
            target: self.previous.target.clone(),
            input: self.input.clone(),
            episodes,
        };
        if !checkpoint.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(DiagnosticFocusUpdate { revisions, checkpoint })
    }
}
