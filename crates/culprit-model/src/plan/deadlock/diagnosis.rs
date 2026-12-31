//! Classify the observed participants and resources before selecting messages or advice.

use super::{Deadlock, DeadlockPattern, DeadlockProcess, DeadlockResource};
use std::collections::{BTreeMap, BTreeSet};

mod advice;
#[cfg(test)]
mod tests;
mod wording;

/// Lookup advice needs a specific object with multiple measured indexes.
/// The published pattern deliberately carries no object names.
#[derive(Clone, Copy)]
pub(super) enum Cause<'a> {
    KeyLookup { table: &'a str, secondary: Option<&'a str> },
    LockConversion,
    OppositeOrder,
    LockEscalation,
    Parallelism,
    Cycle,
}

impl Cause<'_> {
    pub(super) fn pattern(self) -> DeadlockPattern {
        match self {
            Self::KeyLookup { .. } => DeadlockPattern::KeyLookup,
            Self::LockConversion => DeadlockPattern::LockConversion,
            Self::OppositeOrder => DeadlockPattern::OppositeOrder,
            Self::LockEscalation => DeadlockPattern::LockEscalation,
            Self::Parallelism => DeadlockPattern::Parallelism,
            Self::Cycle => DeadlockPattern::Cycle,
        }
    }
}

/// A native parallel wait and a conversion take precedence over index or lock granularity.
pub(super) fn detect(graph: &Deadlock) -> Cause<'_> {
    if graph.resources.iter().any(parallel_wait) || one_session(graph) {
        Cause::Parallelism
    } else if graph.resources.iter().any(conversion) {
        Cause::LockConversion
    } else if let Some(lookup) = key_lookup(&graph.resources) {
        lookup
    } else if graph.resources.iter().any(escalation) {
        Cause::LockEscalation
    } else if graph.resources.len() >= 2 && graph.processes.len() >= 2 {
        Cause::OppositeOrder
    } else {
        Cause::Cycle
    }
}

/// The processes that hold and want none of the locks, although the report has locks of others. The threads of a session
/// belong together, so one with a lock speaks for all of them.
pub(super) fn unplaced(graph: &Deadlock) -> impl Iterator<Item = &DeadlockProcess> {
    let locks = graph.resources.iter().flat_map(|lock| lock.holders.iter().chain(&lock.waiters));
    let named: BTreeSet<_> = locks.map(|lock| lock.process.as_str()).collect();
    let placed = || graph.processes.iter().filter(|process| named.contains(process.id.as_str()));
    let sessions: BTreeSet<_> = placed().filter_map(|process| process.session.as_deref()).collect();
    let has_placed = placed().next().is_some();
    graph.processes.iter().filter(move |process| {
        let has_lock = named.contains(process.id.as_str());
        has_placed && !has_lock && process.session.as_deref().is_none_or(|session| !sessions.contains(session))
    })
}

/// Those that the locks tell something about.
pub(super) fn placed(graph: &Deadlock) -> Vec<&DeadlockProcess> {
    let unplaced: BTreeSet<_> = unplaced(graph).map(|process| process.id.as_str()).collect();
    graph.processes.iter().filter(|process| !unplaced.contains(process.id.as_str())).collect()
}

fn one_session(graph: &Deadlock) -> bool {
    let [first, rest @ ..] = graph.processes.as_slice() else { return false };
    let Some(session) = first.session.as_deref().filter(|id| !id.trim().is_empty()) else { return false };
    !rest.is_empty() && rest.iter().all(|process| process.session.as_deref() == Some(session))
}

fn parallel_wait(resource: &DeadlockResource) -> bool {
    matches!(resource.kind.to_ascii_lowercase().as_str(), "exchangeevent" | "threadpool" | "resourcewait")
}

fn conversion(resource: &DeadlockResource) -> bool {
    let holders: BTreeSet<_> = resource.holders.iter().map(|holder| holder.process.as_str()).collect();
    let waiters: BTreeSet<_> = resource.waiters.iter().map(|waiter| waiter.process.as_str()).collect();
    holders.len() >= 2 && holders.is_subset(&waiters)
}

fn escalation(resource: &DeadlockResource) -> bool {
    table_level(&resource.kind)
        && resource
            .holders
            .iter()
            .chain(&resource.waiters)
            .any(|holder| holder.mode.as_deref().is_some_and(|mode| !is_intent(mode)))
}

fn key_lookup(resources: &[DeadlockResource]) -> Option<Cause<'_>> {
    let mut indexes: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for row in resources.iter().filter(|row| row_level(&row.kind)) {
        if let (Some(object), Some(index)) = (row.object.as_deref(), row.index.as_deref()) {
            indexes.entry(object).or_default().insert(index);
        }
    }
    let (table, indexes) = indexes.into_iter().find(|(_, names)| names.len() >= 2)?;
    let secondary = indexes.into_iter().find(|index| {
        let name = index.to_ascii_lowercase();
        !(name.starts_with("pk") || name == "primary" || name.contains("clust"))
    });
    Some(Cause::KeyLookup { table, secondary })
}

fn is_intent(mode: &str) -> bool {
    matches!(mode, "IS" | "IX" | "IU" | "SIX" | "SIU" | "UIX")
}

fn table_level(kind: &str) -> bool {
    let k = kind.to_ascii_lowercase();
    k == "objectlock" || k == "table" || k == "hobtlock"
}

fn row_level(kind: &str) -> bool {
    let k = kind.to_ascii_lowercase();
    k == "keylock" || k == "ridlock" || k == "pagelock" || k == "record" || k == "transaction" || k == "tuple"
}
