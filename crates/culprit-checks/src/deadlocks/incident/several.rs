//! A server can find several deadlocks in one search and write one report about them. That is one incident. It says how many
//! deadlocks there are, which of them are alike, and in each kind who was rolled back against whom.
use super::{MOST_NAMED_KINDS, MOST_NAMED_PAIRS};
use crate::deadlocks::who;
use culprit_model::{
    QueryHash,
    i18n::Message,
    message,
    plan::deadlock::{Deadlock, DeadlockProcess, DeadlockResource, LockHolder},
};
use std::cmp::Reverse;

type Ran<'d> = (bool, Option<QueryHash>, Option<&'d str>, Option<&'d str>);
type Locked<'d> = (&'d str, Option<&'d str>, Option<&'d str>, Vec<Option<&'d str>>, Vec<Option<&'d str>>);

/// Which statements ran, whose work was rolled back, and which locks they had and wanted. The order says nothing.
fn alike(deadlock: &Deadlock) -> (Vec<Ran<'_>>, Vec<Locked<'_>>) {
    fn modes(holders: &[LockHolder]) -> Vec<Option<&str>> {
        let mut modes: Vec<_> = holders.iter().map(|holder| holder.mode.as_deref()).collect();
        modes.sort_unstable();
        modes
    }
    fn ran(process: &DeadlockProcess) -> Ran<'_> {
        (process.victim, process.query_hash, process.statement.as_deref(), process.procedure.as_deref())
    }
    fn locked(lock: &DeadlockResource) -> Locked<'_> {
        let DeadlockResource { id: _, kind, object, index, holders, waiters } = lock;
        (kind, object.as_deref(), index.as_deref(), modes(holders), modes(waiters))
    }
    let mut statements: Vec<_> = deadlock.processes.iter().map(ran).collect();
    let mut locks: Vec<_> = deadlock.resources.iter().map(locked).collect();
    statements.sort_unstable();
    locks.sort_unstable();
    (statements, locks)
}

/// The deadlocks of one report by their kind, the largest kind first.
pub(super) struct Kinds<'d>(Vec<Vec<&'d Deadlock>>);

impl<'d> Kinds<'d> {
    pub fn of(deadlocks: &'d [Deadlock]) -> Self {
        let mut kinds: Vec<(_, Vec<&Deadlock>)> = Vec::new();
        for deadlock in deadlocks {
            let kind = alike(deadlock);
            match kinds.iter_mut().find(|(known, _)| *known == kind) {
                Some((_, others)) => others.push(deadlock),
                None => kinds.push((kind, vec![deadlock])),
            }
        }
        let mut kinds: Vec<_> = kinds.into_iter().map(|(_, deadlocks)| deadlocks).collect();
        kinds.sort_by_key(|deadlocks| Reverse(deadlocks.len()));
        Self(kinds)
    }

    /// One of each kind that the text speaks of.
    pub fn examples(&self) -> impl Iterator<Item = &'d Deadlock> {
        self.0.iter().take(MOST_NAMED_KINDS).map(|kind| kind[0])
    }

    /// One of each kind comes first. There can be more sessions than an incident has room for, and then the others go.
    pub fn in_order(&self) -> impl Iterator<Item = &'d Deadlock> {
        let firsts = self.0.iter().map(|kind| kind[0]);
        firsts.chain(self.0.iter().flat_map(|kind| &kind[1..]).copied())
    }

    pub fn summary(&self) -> Message {
        message!("check.deadlocks.incident.several", count = self.count(0))
    }

    pub fn sentences(&self) -> impl Iterator<Item = Message> {
        let named = self.0.iter().take(MOST_NAMED_KINDS).map(|kind| of_one_kind(kind));
        let rest = Some(self.count(MOST_NAMED_KINDS)).filter(|rest| *rest > 0);
        named.chain(rest.map(|rest| message!("check.deadlocks.incident.several.rest", n = rest, count = rest)))
    }

    fn count(&self, without_the_first: usize) -> usize {
        self.0.iter().skip(without_the_first).map(Vec::len).sum()
    }
}

fn of_one_kind(deadlocks: &[&Deadlock]) -> Message {
    let messages = &deadlocks[0].messages;
    let story = messages.headline.iter().chain(&messages.explanation).cloned().collect();
    let story = Message::paragraph(story);
    let pairs = deadlocks.iter().take(MOST_NAMED_PAIRS).map(|deadlock| who_against_whom(deadlock)).collect();
    let pairs = Message::sequence(pairs, "; ");
    let more = deadlocks.len().saturating_sub(MOST_NAMED_PAIRS);
    let pairs = if more > 0 {
        message!("check.deadlocks.incident.several.more_pairs", pairs = pairs, count = more)
    } else {
        pairs
    };
    match deadlocks.len() {
        1 => message!("check.deadlocks.incident.several.one", pairs = pairs, story = story),
        count => message!("check.deadlocks.incident.several.alike", count = count, pairs = pairs, story = story),
    }
}

/// The server rolled back the first ones.
fn who_against_whom(deadlock: &Deadlock) -> Message {
    let named = |is_victim: bool| {
        let mut named = Vec::new();
        for process in deadlock.processes.iter().filter(|process| process.victim == is_victim) {
            let name = who(process).unwrap_or_else(|| message!("check.deadlocks.victim.unnamed"));
            // The threads of a parallel query have one name.
            if !named.contains(&name) {
                named.push(name);
            }
        }
        Message::sequence(named, ", ")
    };
    message!("check.deadlocks.incident.several.pair", victims = named(true), others = named(false))
}

#[cfg(test)]
mod tests;
