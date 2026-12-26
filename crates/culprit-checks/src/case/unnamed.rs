//! A prepared transaction that one reading of a wait named and another one didn't. A server can say that somebody waits for
//! one before anybody asks which one it is, and that question can fail.
use super::{
    Case, DerivedActor, DerivedParticipant, DerivedWaitEdge,
    merge::{absorb, agree},
};
use culprit_model::{
    Result, UtcInstant,
    derived_diagnosis::{DerivedUnseen, PreparedTransaction},
};
use culprit_protocol::{
    ActivityWaitOwner, TransactionWaitOwner,
    derived_diagnosis::participants::{DerivedParticipants, DerivedWaitBlocker, DerivedWhen},
};
use std::{cmp::Ordering, collections::BTreeSet};

impl Case {
    /// If the same wait still went on when another reading looked, both saw the same transaction, and it is listed once.
    pub(super) fn name_prepared(&mut self) -> Result<()> {
        let entries = self.participants.entries.iter().rev();
        let unnamed: Vec<_> = entries.filter(|entry| is_unnamed(entry)).map(|entry| entry.id().to_owned()).collect();
        unnamed.iter().try_for_each(|id| self.name(id))
    }

    fn name(&mut self, unnamed: &str) -> Result<()> {
        let edges = std::mem::take(&mut self.participants.edges);
        let mut found = Vec::new();
        for edge in &edges {
            let names = if edge.blocker_id() == Some(unnamed) { self.names_in(&edges, edge) } else { Vec::new() };
            if names.is_empty() {
                self.participants.edges.push(edge.clone());
            }
            for name in names {
                let blocker = DerivedWaitBlocker::Participant { id: name.clone() };
                self.participants.edges.push(DerivedWaitEdge { blocker, ..edge.clone() });
                found.push((name, DerivedWhen::look(edge.observed_at.as_str())));
            }
        }
        let Some(at) = self.participants.entries.iter().position(|entry| entry.id() == unnamed) else { return Ok(()) };
        let mut entry = self.participants.entries.remove(at);
        for (name, when) in &found {
            let mut seen = entry.clone();
            seen.roles.retain(|at| at.when == *when);
            if let Some(named) = self.participants.entries.iter_mut().find(|entry| entry.id() == name) {
                if let (Some(DerivedUnseen::Prepared(known)), Some(DerivedUnseen::Prepared(other))) =
                    (&mut named.unseen, &seen.unseen)
                    && *known < *other
                {
                    known.clone_from(other);
                }
                absorb(named, seen)?;
            }
        }
        // At one look, others can wait for one that nobody has named.
        let left = |when: &DerivedWhen| {
            let mut edges = self.participants.edges.iter().filter(|edge| edge.blocker_id() == Some(unnamed));
            edges.any(|edge| when.is_look_at(&edge.observed_at))
        };
        entry.roles.retain(|at| left(&at.when) || found.iter().all(|(_, when)| *when != at.when));
        if !entry.roles.is_empty() {
            self.participants.entries.insert(at, entry);
        }
        Ok(())
    }

    /// The prepared transactions that another reading saw in front of the same wait. If it didn't name them either, the one
    /// that stands for them.
    fn names_in(&self, edges: &[DerivedWaitEdge], edge: &DerivedWaitEdge) -> Vec<String> {
        let of_this_look = |id: &str| {
            let is_same = |other: &&DerivedWaitEdge| other.waiter == edge.waiter && other.blocker_id() == Some(id);
            edges.iter().filter(is_same).any(|other| other.observed_at == edge.observed_at)
        };
        let others = edges.iter().filter(|other| other.waiter == edge.waiter && is_one_wait(other, edge));
        let mut others: Vec<_> = others
            .filter_map(DerivedWaitEdge::blocker_id)
            // This look told the two apart.
            .filter(|id| !of_this_look(id))
            .filter_map(|id| self.participants.get(id).filter(|entry| is_prepared(entry)))
            .collect();
        others.sort_by_key(|entry| entry.id());
        others.dedup_by_key(|entry| entry.id());
        let has_a_name = others.iter().any(|entry| !is_unnamed(entry));
        others.retain(|entry| !has_a_name || !is_unnamed(entry));
        others.truncate(if has_a_name { usize::MAX } else { 1 });
        others.into_iter().map(|entry| entry.id().to_owned()).collect()
    }
}

/// Whoever reads of two transactions looks for two. A server that doesn't say since when somebody waits can't tell whether a
/// look without a name saw the one that another look named. Then each of these can be it.
pub(super) fn can_be_unnamed(case: &DerivedParticipants) -> Vec<&str> {
    let Some(unnamed) = case.entries.iter().find(|entry| is_unnamed(entry)) else { return Vec::new() };
    let behind = |entry: &DerivedParticipant| {
        let edges = case.edges.iter().filter(|edge| edge.blocker_id() == Some(entry.id()));
        edges.map(|edge| (edge.waiter.as_str(), edge.observed_at.as_str())).collect::<BTreeSet<_>>()
    };
    let without_a_name = behind(unnamed);
    let named = case.entries.iter().filter(|entry| is_prepared(entry) && !is_unnamed(entry));
    // Where one look names both in front of the same request, they are two.
    named.filter(|entry| !without_a_name.is_subset(&behind(entry))).map(name).collect()
}

fn name(entry: &DerivedParticipant) -> &str {
    match &entry.unseen {
        Some(DerivedUnseen::Prepared(PreparedTransaction::Named { name, .. })) => name,
        _ => entry.id(),
    }
}

fn is_prepared(entry: &DerivedParticipant) -> bool {
    let owner = TransactionWaitOwner::Prepared;
    matches!(&entry.actor, Some(DerivedActor::WaitOwner(ActivityWaitOwner::Transaction { owner: is, .. })) if *is == owner)
}

/// The server says that a prepared transaction has the lock, and not which one.
pub(super) fn is_unnamed(entry: &DerivedParticipant) -> bool {
    is_prepared(entry) && !entry.is_identified()
}

/// Whether the wait that the later look saw had begun when the earlier one looked.
fn is_one_wait(one: &DerivedWaitEdge, other: &DerivedWaitEdge) -> bool {
    let at = |edge: &DerivedWaitEdge| UtcInstant::parse(&edge.observed_at).ok();
    let Some((first, second)) = at(one).zip(at(other)) else { return false };
    let (earlier, later, lasted) = match first.cmp(&second) {
        Ordering::Greater => (second, first, one.elapsed_ms),
        Ordering::Equal | Ordering::Less => (first, second, other.elapsed_ms),
    };
    let between = later.millis() - earlier.millis();
    lasted.is_some_and(|lasted| i64::try_from(lasted.get()).is_ok_and(|lasted| lasted >= between))
        && agree(&one.wait_type, &other.wait_type)
        && agree(&one.mode, &other.mode)
}

#[cfg(test)]
mod tests;
