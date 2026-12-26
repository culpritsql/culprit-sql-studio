//! One step of the history without the incidents that break a rule. This is the only place that takes an incident out
//! of a step that is ready to be saved. [`ObservationBatch`](crate::diagnostic_revision::ObservationBatch) leaves out
//! those whose rules it can check itself.
use super::{
    DiagnosticUpdate,
    transition::{after, touched_by},
};
use crate::{
    DiagnosticCheckpoint, DiagnosticLifecycle, capture_digest,
    diagnostic_revision::{DiagnosticCommit, DiagnosticRevision, FocusIntent, RevisionEpisode},
};
use culprit_model::Result;
use std::collections::BTreeSet;

impl<E, I> DiagnosticUpdate<E, I>
where
    E: RevisionEpisode<Intent = I> + Clone,
    I: FocusIntent<Episode = E>,
{
    /// The same step in which these incidents stay as `previous` has them. One that would have opened doesn't open. Who
    /// had to make room isn't kept: that has to be decided again for what is left.
    pub fn without(self, previous: Option<&DiagnosticCheckpoint<E>>, incidents: &BTreeSet<String>) -> Result<Self> {
        let Self { step_id, analyzed_at, revisions, mut historical_episodes, checkpoint } = self;
        let DiagnosticCheckpoint { target, input, mut watch, mut ended, recorded, .. } = checkpoint;
        let is_left_out = |episode: &E| incidents.contains(&episode.history().id);
        let (left_out, revisions) =
            revisions.into_iter().partition::<Vec<_>, _>(|revision| is_left_out(&revision.episode));
        let touched = touched_by(&revisions);
        historical_episodes.retain(|episode| touched.contains(episode.history().id.as_str()));

        // What the next samples remember of them holds no more than the incidents themselves do.
        let histories = || left_out.iter().map(|revision| revision.episode.history());
        let didnt_end = histories().filter(|history| history.lifecycle == DiagnosticLifecycle::Resolved);
        let didnt_end = didnt_end.map(|history| history.id.as_str()).collect::<BTreeSet<_>>();
        ended.retain(|one| !didnt_end.contains(one.id.as_str()));
        if let Some(watch) = &mut watch {
            let known = previous.into_iter().flat_map(|checkpoint| &checkpoint.episodes);
            let known = known.map(|episode| episode.history().id.as_str()).collect::<BTreeSet<_>>();
            let didnt_open = histories().map(|history| history.id.as_str()).filter(|id| !known.contains(id));
            watch.take_back(&didnt_end, &didnt_open.collect());
        }

        let episodes = after(previous, &revisions).into_values().cloned().collect();
        let step_id = capture_digest(&("diagnostic-step-without-v1", step_id, incidents))?;
        let commit = DiagnosticCommit::publish(&target, &input, watch, ended, recorded, episodes, revisions)?;
        let DiagnosticCommit { revisions, checkpoint, .. } = commit;
        Ok(Self { step_id, analyzed_at, revisions, historical_episodes, checkpoint })
    }

    /// The same step, which now also changes an incident that it left as it was. One that had to leave the checkpoint
    /// because it was full can't change any more.
    pub fn with(mut self, revision: DiagnosticRevision<E, I>) -> Result<Self> {
        let id = &revision.episode.history().id;
        let episodes = &mut self.checkpoint.episodes;
        if let Some(unchanged) = episodes.iter_mut().find(|episode| episode.history().id == *id) {
            self.step_id = capture_digest(&("diagnostic-step-with-v1", self.step_id, &revision.id))?;
            unchanged.clone_from(&revision.episode);
            episodes.retain(|episode| episode.checkpoint_identity().is_some());
            self.revisions.push(revision);
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests;
