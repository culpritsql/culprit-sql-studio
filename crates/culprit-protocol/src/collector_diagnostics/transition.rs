//! Check the proposed history against one indexed view of its authenticated predecessors.
use super::DiagnosticUpdate;
use crate::{
    DiagnosticAncestryReference, DiagnosticCheckpoint, DiagnosticLifecycle, MAX_DIAGNOSTIC_EPISODES,
    diagnostic_revision::{
        DiagnosticRevision, EarlierIncident, EarlierMoments, FocusIntent, RevisionEpisode, RevisionSignal,
        TransitionViolation,
    },
};
use culprit_model::UtcInstant;
use std::collections::{BTreeMap, BTreeSet};

/// What of an update breaks a rule of the history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateViolation {
    Checkpoint,
    History,
    /// Only the steps of these incidents do. The rest may hold without them, see [`DiagnosticUpdate::without`].
    Incidents(BTreeMap<String, IncidentViolation>),
}

/// What the step of one incident breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentViolation {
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

/// The incidents as these steps leave them, by their IDs. There may be no room for all of them.
pub(super) fn after<'a, E, I>(
    previous: Option<&'a DiagnosticCheckpoint<E>>,
    revisions: &'a [DiagnosticRevision<E, I>],
) -> BTreeMap<&'a str, &'a E>
where
    E: RevisionEpisode<Intent = I>,
    I: FocusIntent<Episode = E>,
{
    let mut episodes = previous.map(indexed).unwrap_or_default();
    for revision in revisions {
        let id = revision.episode.history().id.as_str();
        if revision.episode.checkpoint_identity().is_some() {
            episodes.insert(id, &revision.episode);
        } else {
            episodes.remove(id);
        }
    }
    episodes
}

/// Every incident is kept as its last revision left it. Only the oldest of those that may go are missing.
fn continues<E: RevisionEpisode>(expected: &BTreeMap<&str, &E>, saved: &BTreeMap<&str, &E>) -> bool {
    if saved.iter().any(|(id, episode)| expected.get(id) != Some(episode)) {
        return false;
    }
    let (kept, gone): (Vec<&E>, Vec<&E>) =
        expected.values().copied().partition(|episode| saved.contains_key(episode.history().id.as_str()));
    let Some(newest_gone) = gone.iter().map(|episode| age(*episode)).max() else { return true };
    gone.iter().all(|episode| age(*episode).is_some())
        && kept.iter().filter_map(|episode| age(*episode)).all(|age| Some(age) > newest_gone)
}

/// The incidents that these steps change, and those that a new one names as the one before it. No other closed incident
/// belongs to an update.
pub fn touched_by<E: RevisionEpisode>(revisions: &[DiagnosticRevision<E, E::Intent>]) -> BTreeSet<&str> {
    let histories = || revisions.iter().map(|revision| revision.episode.history());
    let named = histories().filter_map(|history| Some(history.moments_before()?.id.as_str()));
    histories().map(|history| history.id.as_str()).chain(named).collect()
}

/// The incidents that may go when there is no room, from the first to the last.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MayGo {
    /// It is over. It could only come back, be named in the next one, or get the answer to a question that waits.
    Over,
    Uncertain,
    /// The server is being asked about it, and without the incident its answer reaches nobody.
    Asked,
}

/// Whether nothing would lose its place for this one if there is no room.
pub(crate) fn may_go<E: RevisionEpisode>(episode: &E) -> bool {
    age(episode).is_some()
}

/// What sorts the incidents that may go. `None` for every other incident.
fn age<E: RevisionEpisode>(episode: &E) -> Option<(MayGo, UtcInstant, &str)> {
    let history = episode.history();
    let (may_go, since) = match history.ended_but_kept() {
        Some(ended) => (MayGo::Over, ended),
        None => match history.lifecycle {
            DiagnosticLifecycle::Happened => (MayGo::Over, history.last_seen_at.clone()),
            DiagnosticLifecycle::Uncertain => (MayGo::Uncertain, history.last_seen_at.clone()),
            _ => return None,
        },
    };
    Some((if history.awaits_answer() { MayGo::Asked } else { may_go }, since, history.id.as_str()))
}

/// An uncertain incident of an earlier server start never ends, so in the long run these would take the room that a new
/// incident needs. They stay uncertain in the archive. The oldest go first, and a quarter of the room at once, so that the
/// next samples don't all have to do it. Before them go those that are over: they can't come back any more then. One that
/// the server is being asked about goes only when nobody else can, and then alone. False when there are none.
pub fn forget_oldest<E: RevisionEpisode>(episodes: &mut Vec<E>) -> bool {
    let mut ages = episodes.iter().filter_map(age).collect::<Vec<_>>();
    ages.sort();
    let unasked = ages.partition_point(|(may_go, ..)| *may_go < MayGo::Asked);
    let count = (episodes.len() / 4).clamp(1, unasked.max(1));
    let forgotten = ages.iter().take(count).map(|(_, _, id)| (*id).to_owned()).collect::<BTreeSet<_>>();
    episodes.retain(|episode| !forgotten.contains(&episode.history().id));
    !forgotten.is_empty()
}

impl<E: RevisionEpisode<Intent = I>, I: FocusIntent<Episode = E>> DiagnosticUpdate<E, I> {
    /// The incidents that had to make room while the server was being asked about them, each with its kind of trouble. The
    /// answer reaches nobody.
    pub fn forgotten_questions<'a>(
        &'a self,
        previous: Option<&'a DiagnosticCheckpoint<E>>,
    ) -> BTreeMap<&'a str, &'static str> {
        let mut last = previous.map(indexed).unwrap_or_default();
        last.extend(self.revisions.iter().map(|revision| (revision.episode.history().id.as_str(), &revision.episode)));
        let kept = indexed(&self.checkpoint);
        let was_asked = |episode: &E| age(episode).is_some_and(|(may_go, ..)| may_go == MayGo::Asked);
        last.into_iter()
            .filter(|(id, episode)| was_asked(episode) && !kept.contains_key(id))
            .map(|(id, episode)| (id, episode.history().signal.opened_by()))
            .collect()
    }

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
        let prior = self.with_reconciled_history(&previous.map(indexed).unwrap_or_default())?;
        let mut changed = BTreeSet::new();
        let mut captures = BTreeSet::new();
        let mut broken = BTreeMap::new();
        for revision in &self.revisions {
            let id = revision.episode.history().id.as_str();
            let links = match self.checked_step(revision, &prior) {
                Ok(links) if changed.insert(id) => links,
                Ok(_) => {
                    broken.insert(id.to_owned(), IncidentViolation::Revision);
                    continue;
                }
                Err(violation) => {
                    broken.insert(id.to_owned(), violation);
                    continue;
                }
            };
            captures.extend(links.into_iter().map(|link| link.observation_id()));
            // A stopped investigation may have a sealed attempt even without an answer.
            if let Some(attempt) = revision.investigation.as_ref().and_then(|event| event.attempt.as_ref())
                && attempt.manifest_sha256.is_some()
            {
                captures.insert(attempt.capture.observation_id.as_str());
            }
        }
        if !broken.is_empty() {
            return Err(UpdateViolation::Incidents(broken));
        }
        let touched = touched_by(&self.revisions);
        if self.historical_episodes.iter().any(|episode| !touched.contains(episode.history().id.as_str())) {
            return Err(UpdateViolation::History);
        }
        if !continues(&after(previous, &self.revisions), &indexed(&self.checkpoint)) {
            return Err(UpdateViolation::Checkpoint);
        }
        Ok(CheckedTransition { prior, captures })
    }

    /// What the step of one incident refers to.
    fn checked_step<'a>(
        &self,
        revision: &'a DiagnosticRevision<E, I>,
        prior: &BTreeMap<&str, &E>,
    ) -> Result<Vec<DiagnosticAncestryReference<'a>>, IncidentViolation> {
        let is_of_target = || {
            let scope = revision.episode.history().scope.target.telemetry_id();
            scope.is_ok_and(|scope| self.checkpoint.target.telemetry_id().is_ok_and(|target| scope == target))
        };
        if revision.controller_version != self.checkpoint.controller_version
            || revision.analyzed_at != self.analyzed_at
            || !is_of_target()
        {
            return Err(IncidentViolation::Revision);
        }
        let links = revision.referenced_evidence().map_err(|_| IncidentViolation::Revision)?;
        let history = revision.episode.history();
        let before = prior.get(history.id.as_str()).copied();
        revision.check_predecessor(before).map_err(IncidentViolation::Transition)?;
        let is_true = |link: &EarlierIncident| {
            prior.get(link.id.as_str()).is_some_and(|earlier| earlier.history().is_named_by(link))
        };
        if before.is_none() && !history.earlier.as_ref().is_none_or(is_true) {
            return Err(IncidentViolation::Transition(TransitionViolation::EarlierIncident));
        }
        let is_before = |before: &EarlierMoments| {
            prior.get(before.id.as_str()).is_some_and(|earlier| earlier.history().is_moments_before(before))
        };
        if before.is_none() && !history.moments_before().is_none_or(is_before) {
            return Err(IncidentViolation::Transition(TransitionViolation::EarlierIncident));
        }
        Ok(links)
    }

    /// An incident that has left the checkpoint can still get a better answer through an explicit revision. It cannot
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
            if !episode.is_valid() || episode.checkpoint_identity().is_some() {
                return Err(UpdateViolation::History);
            }
            let id = episode.history().id.as_str();
            if prior.insert(id, episode).is_some() {
                return Err(if active.contains_key(id) {
                    let violation = IncidentViolation::Transition(TransitionViolation::PreviousRevision);
                    UpdateViolation::Incidents(BTreeMap::from([(id.to_owned(), violation)]))
                } else {
                    UpdateViolation::History
                });
            }
        }
        Ok(prior)
    }
}
