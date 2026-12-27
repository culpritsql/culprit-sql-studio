//! A hold that ended by time isn't an answer. So one read goes first, and the others of its group follow when it has come
//! back complete.
use super::{scheduler::RESOURCE_GAP, wait};
use culprit_collector::service::{GroupWait, WaitReason};
use std::{collections::BTreeMap, time::Duration};

/// So many reads in a row may come back incomplete before the group waits as long as after a new loss of contact.
const INCOMPLETE: u32 = 3;

/// By group. A restart forgets them, because every hold then waits for its whole time again.
#[derive(Default)]
pub(super) struct Trials(BTreeMap<String, Trial>);

#[derive(Default)]
struct Trial {
    /// How long the last hold had to wait if contact was lost only once.
    wait: Duration,
    /// How often in a row contact was lost, or no read came back complete.
    losses: u32,
    incomplete: u32,
    again_at: Duration,
    /// The connection of the last try, while the group waits for longer than between two tries.
    paused: Option<String>,
}

impl Trials {
    pub fn losses(&self, group: &str) -> u32 {
        self.0.get(group).map_or(0, |trial| trial.losses)
    }

    pub fn begin(&mut self, group: String, wait: Duration, now: Duration) {
        let trial = self.0.entry(group).or_default();
        trial.wait = wait;
        trial.losses = trial.losses.saturating_add(1);
        trial.incomplete = 0;
        trial.again_at = now;
    }

    /// The long wait that begins now, if any.
    pub fn read(&mut self, group: &str, connection: &str, complete: bool, now: Duration) -> Option<GroupWait> {
        if complete {
            self.0.remove(group);
        }
        let trial = self.0.get_mut(group)?;
        trial.incomplete += 1;
        if trial.incomplete < INCOMPLETE {
            trial.again_at = now.saturating_add(RESOURCE_GAP);
            return None;
        }
        let wait = wait::repeated(trial.wait, trial.losses);
        trial.losses = trial.losses.saturating_add(1);
        trial.incomplete = 0;
        trial.again_at = now.saturating_add(wait);
        trial.paused = Some(connection.into());
        Some(paused_wait(group, connection, Some(wait)))
    }

    /// The groups that may not be read yet, and until when.
    pub fn waiting(&self, now: Duration) -> impl Iterator<Item = (&String, Duration)> {
        self.0.iter().map(|(group, trial)| (group, trial.again_at)).filter(move |(_, at)| *at > now)
    }

    /// The long waits that are over.
    pub fn over(&mut self, now: Duration) -> Vec<GroupWait> {
        let over = self.0.iter_mut().filter(|(_, trial)| trial.again_at <= now);
        over.filter_map(|(group, trial)| Some(paused_wait(group, &trial.paused.take()?, None))).collect()
    }
}

fn paused_wait(group: &str, connection: &str, next: Option<Duration>) -> GroupWait {
    GroupWait {
        group: group.into(),
        connection: connection.into(),
        reason: WaitReason::IncompleteReads,
        waited: Duration::ZERO,
        resumes: next,
        next,
    }
}

#[cfg(test)]
mod tests;
