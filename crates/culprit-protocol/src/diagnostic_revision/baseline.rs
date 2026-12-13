//! Build one diagnostic checkpoint from immutable prior episodes and a batch of native observations.
use super::{DiagnosticCommit, DiagnosticRevision, RevisionEpisode, RevisionEvent};
use crate::{
    CheckpointEpisode, CollectionTarget, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticLifecycle,
    MAX_DIAGNOSTIC_EPISODES, diagnostic_scope::DiagnosticScope, invalid_page,
};
use culprit_model::{Result, error_detail::DeliveryProblem, parse_utc_instant};
use std::collections::{BTreeMap, BTreeSet};

/// One observation can advance a given episode at most once. Unchanged episodes stay borrowed until publication.
pub struct ObservationBatch<'a, Episode, Event> {
    input: &'a DiagnosticCaptureRef,
    target: &'a CollectionTarget,
    analyzed_at: &'a str,
    prior: BTreeMap<&'a str, &'a Episode>,
    active: BTreeMap<String, &'a Episode>,
    observed: BTreeSet<String>,
    revisions: Vec<DiagnosticRevision<Episode, Event>>,
}

impl<'a, Episode, Event> ObservationBatch<'a, Episode, Event>
where
    Episode: CheckpointEpisode + RevisionEpisode<Event> + Clone,
    Event: RevisionEvent<Episode>,
{
    pub fn admit(
        previous: Option<&'a DiagnosticCheckpoint<Episode>>,
        historical: &'a [Episode],
        scope: &'a DiagnosticScope<Episode::Source>,
        input: &'a DiagnosticCaptureRef,
        analyzed_at: &'a str,
    ) -> Result<Self>
    where
        Episode::Signal: 'a,
    {
        if !input.is_valid()
            || parse_utc_instant(analyzed_at).is_err()
            || previous.is_some_and(|checkpoint| {
                checkpoint.controller_version != Episode::CONTROLLER_VERSION
                    || !checkpoint.target.same_resource(&scope.target)
                    || !checkpoint.is_valid()
            })
        {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        let key = scope.key()?;
        if historical
            .iter()
            .any(|episode| !episode.is_valid() || !episode.history().scope.target.same_resource(&scope.target))
        {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        let mut prior = BTreeMap::new();
        let mut active = BTreeMap::new();
        for episode in previous.into_iter().flat_map(|checkpoint| &checkpoint.episodes).chain(historical) {
            let history = episode.history();
            if prior.insert(history.id, episode).is_some()
                || history.lifecycle != DiagnosticLifecycle::Resolved
                    && history.scope.key()? == key
                    && active.insert(episode.signal_key()?, episode).is_some()
            {
                return Err(culprit_model::locate_error!(invalid_page()));
            }
        }
        Ok(Self {
            input,
            target: &scope.target,
            analyzed_at,
            prior,
            active,
            observed: BTreeSet::new(),
            revisions: Vec::new(),
        })
    }

    pub fn active(&self, key: &str) -> Option<&'a Episode> {
        self.active.get(key).copied()
    }

    /// The caller decides whether absence is meaningful under the actual native coverage.
    pub fn unobserved(&self) -> Vec<&'a Episode> {
        self.prior
            .iter()
            .filter_map(|(id, episode)| {
                (!self.observed.contains(*id) && episode.history().lifecycle != DiagnosticLifecycle::Resolved)
                    .then_some(*episode)
            })
            .collect()
    }

    pub fn record(&mut self, episode: Episode) -> Result<()> {
        let id = episode.history().id;
        if !self.observed.insert(id.to_owned()) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        let before = self.prior.get(id).copied();
        if let Some(revision) = DiagnosticRevision::between(before, episode, self.analyzed_at)? {
            self.revisions.push(revision);
        }
        Ok(())
    }

    pub fn finish(self) -> Result<DiagnosticCommit<Episode, Event>> {
        let mut current = self.prior;
        for revision in &self.revisions {
            current.insert(revision.episode.history().id, &revision.episode);
        }
        let episodes: Vec<_> =
            current.into_values().filter(|episode| episode.checkpoint_identity().is_some()).cloned().collect();
        if episodes.len() > MAX_DIAGNOSTIC_EPISODES {
            return Err(DeliveryProblem::Capacity.error());
        }
        let checkpoint = DiagnosticCheckpoint {
            controller_version: Episode::CONTROLLER_VERSION,
            target: self.target.clone(),
            input: self.input.clone(),
            episodes,
        };
        if !checkpoint.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(DiagnosticCommit { revisions: self.revisions, checkpoint })
    }
}
