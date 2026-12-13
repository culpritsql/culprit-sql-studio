//! Immutable diagnostic history. The episode owns native eligibility while this module
//! owns sequence, event installation, original receipts and the stable revision digest.
use crate::{DiagnosticAncestryReference, DiagnosticEvidenceRef, capture_digest, invalid_page};
use culprit_model::{Result, error_detail::DeliveryProblem, parse_utc_instant};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod focused_result;
pub use focused_result::{FocusResult, FocusState, FocusedEpisode};
mod focus;
pub use focus::{FocusIntent, FocusPlan, FocusedCheckpoint};
mod baseline;
pub use baseline::ObservationBatch;
mod receipts;
pub use receipts::RevisionEvidence;
mod history;
pub use history::{EpisodeHistory, RecoveryBasis, TransitionViolation, episode_id};

pub struct DiagnosticCommit<Episode, Event> {
    pub revisions: Vec<DiagnosticRevision<Episode, Event>>,
    pub checkpoint: crate::DiagnosticCheckpoint<Episode>,
}

impl<Episode: crate::CheckpointEpisode, Event> DiagnosticCommit<Episode, Event> {
    /// Seal a checkpoint only after validating all retained episode owners and original receipts together.
    pub fn publish(
        target: &crate::CollectionTarget,
        input: &crate::DiagnosticCaptureRef,
        episodes: Vec<Episode>,
        revisions: Vec<DiagnosticRevision<Episode, Event>>,
    ) -> Result<Self> {
        if episodes.len() > crate::MAX_DIAGNOSTIC_EPISODES {
            return Err(DeliveryProblem::Capacity.error());
        }
        let checkpoint = crate::DiagnosticCheckpoint {
            controller_version: Episode::CONTROLLER_VERSION,
            target: target.clone(),
            input: input.clone(),
            episodes,
        };
        if !checkpoint.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(Self { revisions, checkpoint })
    }
}

pub trait RevisionEpisode<Event>: crate::CheckpointEpisode + PartialEq + Serialize {
    const MAX_INPUTS: usize;

    fn is_valid(&self) -> bool;
    type Source: crate::diagnostic_scope::DiagnosticSource;
    type Signal: PartialEq;

    fn history(&self) -> EpisodeHistory<'_, Self::Source, Self::Signal>;
    fn signal_key(&self) -> Result<String>;
    fn accepts_read_transition(&self, next: &Self) -> bool;
    fn revision(&self) -> &str {
        self.history().revision
    }
    fn advance_to(&mut self, revision: u64);
    fn event_key(&self) -> Option<&str> {
        self.history().event_key
    }
    fn install_event(&mut self, key: String);
    fn visit_originals<'a>(&'a self, event: Option<&'a Event>, evidence: &mut RevisionEvidence<'a>) -> Result<()>;
}

pub trait RevisionEvent<Episode>: Serialize {
    fn matches_episode(&self, episode: &Episode) -> bool;
    fn key(&self) -> Result<String>;
}

pub fn revision_number(value: &str) -> Option<u64> {
    value.parse::<u64>().ok().filter(|parsed| *parsed > 0 && parsed.to_string() == value)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct DiagnosticRevision<Episode, Event> {
    pub id: String,
    pub controller_version: u32,
    pub episode: Episode,
    pub previous_revision: Option<String>,
    pub inputs: Vec<DiagnosticEvidenceRef>,
    pub analyzed_at: String,
    /// Present only when this transition installs a new immutable investigation event.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub investigation: Option<Box<Event>>,
}

impl<Episode: RevisionEpisode<Event>, Event: RevisionEvent<Episode>> DiagnosticRevision<Episode, Event> {
    pub fn is_valid(&self) -> bool {
        self.referenced_evidence().is_ok()
    }

    fn follows_previous(&self) -> bool {
        let Some(number) = revision_number(self.episode.revision()) else { return false };
        match &self.previous_revision {
            Some(previous) => revision_number(previous).and_then(|value| value.checked_add(1)) == Some(number),
            None => number == 1,
        }
    }

    fn event_is_consistent(&self) -> bool {
        match self.investigation.as_deref() {
            Some(event) => {
                event.matches_episode(&self.episode)
                    && event.key().is_ok_and(|key| self.episode.event_key() == Some(key.as_str()))
            }
            None => self.previous_revision.is_some() || self.episode.event_key().is_none(),
        }
    }

    /// The caller still authenticates the manifest and original rows. This walk checks that
    /// each named position and capture has a single meaning across every saved role.
    pub fn referenced_evidence(&self) -> Result<Vec<DiagnosticAncestryReference<'_>>> {
        if self.controller_version == 0
            || self.inputs.len() > Episode::MAX_INPUTS
            || !self.follows_previous()
            || parse_utc_instant(&self.analyzed_at).is_err()
            || !self.episode.is_valid()
            || !self.event_is_consistent()
            || !self.expected_id().is_ok_and(|expected| expected == self.id)
        {
            return Err(DeliveryProblem::Integrity.error());
        }
        let mut walk = RevisionEvidence::from_inputs(&self.inputs)?;
        self.episode.visit_originals(self.investigation.as_deref(), &mut walk)?;
        walk.verified_links()
    }

    pub fn expected_id(&self) -> Result<String> {
        capture_digest(&(
            "diagnostic-revision-v1",
            self.controller_version,
            &self.episode,
            &self.previous_revision,
            &self.inputs,
            &self.investigation,
        ))
    }

    /// A native state transition cannot replace the compact owner-event reference.
    pub fn between(before: Option<&Episode>, next: Episode, at: &str) -> Result<Option<Self>> {
        Self::with_inputs(before, next, at, &[])
    }

    /// Admit supplemental original receipts before sealing the revision. Repeated references
    /// retain their first position, while conflicts at a single position are rejected.
    pub fn with_inputs(
        before: Option<&Episode>,
        next: Episode,
        at: &str,
        focused_inputs: &[&DiagnosticEvidenceRef],
    ) -> Result<Option<Self>> {
        if before.and_then(Episode::event_key) != next.event_key() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Self::transition(before, next, None, at, focused_inputs)
    }

    /// A different attempt remains history even if the native symptom and analysis status did not change.
    pub fn with_investigation(before: &Episode, mut next: Episode, event: Event, at: &str) -> Result<Option<Self>> {
        if !event.matches_episode(before) || !event.matches_episode(&next) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        let key = event.key()?;
        let changed = before.event_key() != Some(&key);
        next.install_event(key);
        Self::transition(Some(before), next, changed.then(|| Box::new(event)), at, &[])
    }

    fn transition(
        before: Option<&Episode>,
        mut next: Episode,
        investigation: Option<Box<Event>>,
        at: &str,
        focused_inputs: &[&DiagnosticEvidenceRef],
    ) -> Result<Option<Self>> {
        if parse_utc_instant(at).is_err() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        if let Some(before) = before {
            if !before.is_valid() {
                return Err(culprit_model::locate_error!(invalid_page()));
            }
            if before == &next {
                return Ok(None);
            }
            let number = revision_number(before.revision())
                .and_then(|value| value.checked_add(1))
                .ok_or_else(|| culprit_model::locate_error!(invalid_page()))?;
            next.advance_to(number);
        }
        let mut walk = RevisionEvidence::default();
        next.visit_originals(investigation.as_deref(), &mut walk)
            .map_err(|_| culprit_model::locate_error!(invalid_page()))?;
        // Supplemental parent and shared-owner receipts follow the episode inputs in the
        // existing digest order. Admit them before signing, under the same uniqueness and count limits.
        for reference in focused_inputs {
            walk.input(crate::DiagnosticAncestryRole::Investigation, reference)
                .map_err(|_| culprit_model::locate_error!(invalid_page()))?;
        }
        let inputs = walk.into_inputs(Episode::MAX_INPUTS)?;
        let mut revision = Self {
            id: String::new(),
            controller_version: Episode::CONTROLLER_VERSION,
            episode: next,
            previous_revision: before.map(|episode| episode.revision().to_owned()),
            inputs,
            analyzed_at: at.into(),
            investigation,
        };
        revision.check_predecessor(before).map_err(|_| culprit_model::locate_error!(invalid_page()))?;
        revision.id = revision.expected_id()?;
        if !revision.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(Some(revision))
    }
}
