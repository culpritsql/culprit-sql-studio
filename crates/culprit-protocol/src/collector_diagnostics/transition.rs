//! Check the proposed history against one indexed view of its authenticated predecessors.
use super::DiagnosticUpdate;
use crate::{
    DiagnosticCheckpoint, DiagnosticLifecycle, MAX_DIAGNOSTIC_EPISODES,
    diagnostic_revision::{FocusIntent, OriginalSpan, RevisionEpisode, RevisionSignal, TransitionViolation},
};
use culprit_model::UtcInstant;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateViolation {
    Checkpoint,
    History,
    Revision,
    Transition(TransitionViolation),
}

/// Only a fully checked transition can supply pins or authorize reuse of a predecessor.
pub struct CheckedTransition<'a, Episode> {
    prior: BTreeMap<&'a str, &'a Episode>,
    captures: BTreeSet<&'a str>,
}

impl<'a, Episode> CheckedTransition<'a, Episode> {
    pub fn previous(&self, id: &str) -> Option<&'a Episode> {
        self.prior.get(id).copied()
    }

    /// The immutable revisions own these pins independently of the current checkpoint.
    pub fn capture_ids(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.captures.iter().copied()
    }
}

fn indexed<E: RevisionEpisode>(checkpoint: &DiagnosticCheckpoint<E>) -> BTreeMap<&str, &E> {
    checkpoint.episodes.iter().map(|episode| (episode.history().id.as_str(), episode)).collect()
}

/// Every incident is kept as its last revision left it. Only the oldest uncertain ones may go, to make room.
fn continues<E: RevisionEpisode>(expected: &BTreeMap<&str, &E>, saved: &BTreeMap<&str, &E>) -> bool {
    if saved.iter().any(|(id, episode)| expected.get(id) != Some(episode)) {
        return false;
    }
    let (kept, gone): (Vec<&E>, Vec<&E>) =
        expected.values().copied().partition(|episode| saved.contains_key(episode.history().id.as_str()));
    let Some(newest_gone) = gone.iter().map(|episode| uncertain_age(*episode)).max() else { return true };
    gone.iter().all(|episode| uncertain_age(*episode).is_some())
        && kept.iter().filter_map(|episode| uncertain_age(*episode)).all(|age| Some(age) > newest_gone)
}

/// What sorts uncertain incidents from the oldest to the newest. None for every other incident.
fn uncertain_age<E: RevisionEpisode>(episode: &E) -> Option<(&UtcInstant, &str)> {
    let history = episode.history();
    (history.lifecycle == DiagnosticLifecycle::Uncertain).then_some((&history.last_seen_at, history.id.as_str()))
}

/// An uncertain incident of an earlier server start never ends, so in the long run these would take the room that a new
/// incident needs. They stay uncertain in the archive. The oldest go first, and a quarter of the room at once, so that the
/// next samples don't all have to do it. False when there are none.
pub fn forget_oldest_uncertain<E: RevisionEpisode>(episodes: &mut Vec<E>) -> bool {
    let mut ages = episodes.iter().filter_map(uncertain_age).collect::<Vec<_>>();
    ages.sort();
    let count = (episodes.len() / 4).max(1);
    let forgotten = ages.iter().take(count).map(|(_, id)| (*id).to_owned()).collect::<BTreeSet<_>>();
    episodes.retain(|episode| !forgotten.contains(&episode.history().id));
    !forgotten.is_empty()
}

impl<E: RevisionEpisode<Intent = I>, I: FocusIntent<Episode = E>> DiagnosticUpdate<E, I> {
    pub fn checked_transition<'a>(
        &'a self,
        previous: Option<&'a DiagnosticCheckpoint<E>>,
    ) -> Result<CheckedTransition<'a, E>, UpdateViolation> {
        if self.revisions.len() > MAX_DIAGNOSTIC_EPISODES
            || self.checkpoint.controller_version != E::CONTROLLER_VERSION
            || !self.checkpoint.is_valid()
            || previous.is_some_and(|checkpoint| {
                checkpoint.controller_version != self.checkpoint.controller_version
                    || !checkpoint.target.same_resource(&self.checkpoint.target)
                    || !checkpoint.is_valid()
            })
        {
            return Err(UpdateViolation::Checkpoint);
        }
        let mut expected = previous.map(indexed).unwrap_or_default();
        let prior = self.with_reconciled_history(&expected)?;
        let mut changed = BTreeSet::new();
        let mut captures = BTreeSet::new();
        let target = self.checkpoint.target.telemetry_id().map_err(|_| UpdateViolation::Checkpoint)?;
        for revision in &self.revisions {
            let history = revision.episode.history();
            let id = history.id.as_str();
            if revision.controller_version != self.checkpoint.controller_version
                || revision.analyzed_at != self.analyzed_at
                || history.scope.target.telemetry_id().map_err(|_| UpdateViolation::Revision)? != target
                || !changed.insert(id)
            {
                return Err(UpdateViolation::Revision);
            }
            let links = revision.referenced_evidence().map_err(|_| UpdateViolation::Revision)?;
            revision.check_predecessor(prior.get(id).copied()).map_err(UpdateViolation::Transition)?;
            captures.extend(links.into_iter().map(|link| link.observation_id()));
            // A stopped investigation may have a sealed attempt even without an answer.
            if let Some(attempt) = revision.investigation.as_ref().and_then(|event| event.attempt.as_ref())
                && attempt.manifest_sha256.is_some()
            {
                captures.insert(attempt.capture.observation_id.as_str());
            }
            if revision.episode.checkpoint_identity().is_some() {
                expected.insert(id, &revision.episode);
            } else {
                expected.remove(id);
            }
        }
        if self.historical_episodes.iter().any(|episode| !changed.contains(episode.history().id.as_str())) {
            return Err(UpdateViolation::History);
        }
        if !continues(&expected, &indexed(&self.checkpoint)) {
            return Err(UpdateViolation::Checkpoint);
        }
        Ok(CheckedTransition { prior, captures })
    }

    /// A terminal predecessor may rejoin through an explicit revision. It cannot
    /// replace an active predecessor or silently become part of the next checkpoint.
    fn with_reconciled_history<'a>(
        &'a self,
        active: &BTreeMap<&'a str, &'a E>,
    ) -> Result<BTreeMap<&'a str, &'a E>, UpdateViolation> {
        if self.historical_episodes.len() > self.revisions.len() {
            return Err(UpdateViolation::History);
        }
        let mut prior = active.clone();
        for episode in &self.historical_episodes {
            if !matches!(episode.history().signal.original_span(), Some(OriginalSpan::Historical))
                || !episode.is_valid()
                || episode.checkpoint_identity().is_some()
            {
                return Err(UpdateViolation::History);
            }
            let id = episode.history().id.as_str();
            if prior.insert(id, episode).is_some() {
                return Err(if active.contains_key(id) {
                    UpdateViolation::Transition(TransitionViolation::PreviousRevision)
                } else {
                    UpdateViolation::History
                });
            }
        }
        Ok(prior)
    }
}
