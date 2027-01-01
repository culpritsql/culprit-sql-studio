//! What the polls of each server that has a database left. A primary and its readable copies are one database with one
//! checkpoint, but each of them has its own requests, so a poll of one says nothing about those of another.
use super::PollWatch;
use crate::{CollectionTarget, SourcePartition, diagnostic_scope::DiagnosticScope};
use culprit_model::{UtcInstant, serialization::json_size};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::BTreeSet};
use ts_rs::TS;

/// So many servers of one database fit in here, whatever its engine is. A server that has started again counts anew.
pub const MAX_WATCHES: usize = 64;
/// So much can all of them take together. The one that was polled last always stays.
pub const MAX_WATCHES_BYTES: usize = 384 * 1024;
/// What a server left that nobody has polled for so long says nothing about the next poll. The statements of a nightly job
/// come back the next day.
pub const REMEMBERED_HOURS: i64 = 25;
/// A server whose last poll is more recent than this is probably still polled.
const STILL_POLLED_MINUTES: i64 = 15;

/// The server that was polled last is at the end.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(transparent)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PollWatches(Vec<PollWatch>);

impl PollWatches {
    /// What a poll of this server goes on from. No other place decides which one that is.
    pub fn of<'a>(&self, server: impl Into<PolledServer<'a>>) -> Option<&PollWatch> {
        self.place_of(server.into()).map(|at| &self.0[at])
    }

    pub fn of_mut<'a>(&mut self, server: impl Into<PolledServer<'a>>) -> Option<&mut PollWatch> {
        self.place_of(server.into()).map(|at| &mut self.0[at])
    }

    /// If nothing is left of this run, a poll that didn't say its run can be of it.
    fn place_of(&self, server: PolledServer<'_>) -> Option<usize> {
        let of_this_run = self.0.iter().rposition(|watch| watch.partition == *server.partition);
        of_this_run.or_else(|| self.0.iter().rposition(|watch| server.goes_on_from(watch)))
    }

    pub fn iter(&self) -> impl Iterator<Item = &PollWatch> {
        self.0.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Takes in what a poll left, in place of what the one before it on the same server had left. True if there are too
    /// many servers, and one had to go that is probably still polled.
    pub(crate) fn keep(&mut self, watch: PollWatch) -> bool {
        let mut room = MAX_WATCHES_BYTES.saturating_sub(bytes(&watch));
        let at = watch.at.clone();
        let mut others = std::mem::take(&mut self.0);
        others.retain(|one| !PolledServer::from(&watch).goes_on_from(one));
        let mut kept = vec![watch];
        let mut forgot = false;
        for one in others.into_iter().rev() {
            let (silent, taken) = (silent_minutes(&one, &at), bytes(&one));
            if silent >= REMEMBERED_HOURS * 60 {
                continue;
            }
            if kept.len() < MAX_WATCHES && taken <= room {
                room -= taken;
                kept.push(one);
            } else {
                forgot |= silent < STILL_POLLED_MINUTES;
            }
        }
        kept.reverse();
        self.0 = kept;
        forgot
    }

    /// These incidents didn't take what the last poll said about them. No other server's memory names them.
    pub(crate) fn take_back(&mut self, didnt_end: &BTreeSet<&str>, didnt_open: &BTreeSet<&str>) {
        self.0.iter_mut().for_each(|watch| watch.take_back(didnt_end, didnt_open));
    }

    pub(crate) fn is_valid_for(&self, target: &CollectionTarget) -> bool {
        let is_alone = |watch: &PollWatch| self.0.iter().filter(|one| one.partition == watch.partition).count() == 1;
        let is_valid = |watch: &PollWatch| watch.is_valid() && watch.partition.is_valid_for(target) && is_alone(watch);
        self.0.len() <= MAX_WATCHES && self.0.iter().all(is_valid)
    }
}

/// Whose poll it is.
#[derive(Clone, Copy)]
pub struct PolledServer<'a> {
    partition: &'a SourcePartition,
    /// See [`PollWatch::hides_its_start`].
    hides_its_start: bool,
}

impl PolledServer<'_> {
    fn goes_on_from(self, before: &PollWatch) -> bool {
        before.partition == *self.partition
            || (before.hides_its_start || self.hides_its_start) && before.partition.same_member(self.partition)
    }
}

impl<'a> From<&'a SourcePartition> for PolledServer<'a> {
    fn from(partition: &'a SourcePartition) -> Self {
        Self { partition, hides_its_start: false }
    }
}

impl<'a, Source> From<&'a DiagnosticScope<Source>> for PolledServer<'a> {
    fn from(scope: &'a DiagnosticScope<Source>) -> Self {
        Self { partition: &scope.partition, hides_its_start: scope.hidden_start.is_some() }
    }
}

impl<'a> From<&'a PollWatch> for PolledServer<'a> {
    fn from(watch: &'a PollWatch) -> Self {
        Self { partition: &watch.partition, hides_its_start: watch.hides_its_start }
    }
}

impl PollWatch {
    /// The same for a poll of this scope. One of the two polls didn't say when its server was started, so they have other
    /// scopes and are about the same sessions.
    pub fn in_scope(&self, (server, scope_id): (&SourcePartition, &str)) -> Cow<'_, Self> {
        if self.partition == *server {
            return Cow::Borrowed(self);
        }
        Cow::Owned(Self { partition: server.clone(), scope_id: scope_id.into(), ..self.clone() })
    }
}

impl From<PollWatch> for PollWatches {
    fn from(watch: PollWatch) -> Self {
        Self(vec![watch])
    }
}

/// With the comma after it. What can't be counted doesn't fit.
fn bytes(watch: &PollWatch) -> usize {
    json_size(watch, MAX_WATCHES_BYTES).map_or(usize::MAX, |bytes| bytes + 1)
}

fn silent_minutes(watch: &PollWatch, now: &UtcInstant) -> i64 {
    (now.datetime() - watch.at.datetime()).num_minutes()
}

#[cfg(test)]
mod tests;
