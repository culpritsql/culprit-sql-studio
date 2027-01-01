//! A server can write one report for all deadlocks that it finds at once. SQL Server does.

use super::{Deadlock, DeadlockProcess, DeadlockResource};
use crate::Digest;
use std::collections::{BTreeMap, BTreeSet};

/// Raise it when the parts of a report get their IDs in another way.
const ONE_OF_A_REPORT: &str = "deadlock-of-a-report-1";

/// What hangs together. The first numbers are the processes, and each lock and each name of something gets the next one.
struct Groups<'a> {
    parents: Vec<usize>,
    named: BTreeMap<(&'static str, &'a str), usize>,
}

impl<'a> Groups<'a> {
    fn of(processes: usize) -> Self {
        Self { parents: (0..processes).collect(), named: BTreeMap::new() }
    }

    fn another(&mut self) -> usize {
        self.parents.push(self.parents.len());
        self.parents.len() - 1
    }

    fn named(&mut self, kind: &'static str, name: &'a str) -> usize {
        if let Some(number) = self.named.get(&(kind, name)) {
            return *number;
        }
        let number = self.another();
        self.named.insert((kind, name), number);
        number
    }

    /// The smallest number of the group, so a group with a process always has the number of one.
    fn first(&mut self, mut member: usize) -> usize {
        while self.parents[member] != member {
            self.parents[member] = self.parents[self.parents[member]];
            member = self.parents[member];
        }
        member
    }

    fn join(&mut self, one: usize, other: usize) {
        let (one, other) = (self.first(one), self.first(other));
        self.parents[one.max(other)] = one.min(other);
    }
}

/// The number of its deadlock for each process and for each lock, and how many deadlocks there are.
///
/// Processes belong to the same one if one entry of the locks names them, or if they work for the same session, as the
/// threads of a parallel query do. Two entries can have the name of the same lock, but a saved report no longer says so, and
/// it has to give the same deadlocks. The server ends somebody in each deadlock. So whatever has no lock or no victim isn't
/// one of its own. It stays with the first one, whose explanation then says so.
fn deadlock_of_each(processes: &[DeadlockProcess], locks: &[DeadlockResource]) -> (Vec<usize>, Vec<usize>, usize) {
    let mut groups = Groups::of(processes.len());
    for (number, process) in processes.iter().enumerate() {
        for (kind, name) in [("process", Some(&process.id)), ("session", process.session.as_ref())] {
            if let Some(name) = name.filter(|name| !name.is_empty()) {
                let named = groups.named(kind, name);
                groups.join(number, named);
            }
        }
    }
    let locks: Vec<_> = locks
        .iter()
        .map(|lock| {
            let own = groups.another();
            for holder in lock.holders.iter().chain(&lock.waiters) {
                let named = groups.named("process", &holder.process);
                groups.join(own, named);
            }
            own
        })
        .collect();
    let of_processes: Vec<_> = (0..processes.len()).map(|process| groups.first(process)).collect();
    let of_locks: BTreeSet<_> = locks.iter().map(|lock| groups.first(*lock)).collect();
    let victims = of_processes.iter().zip(processes).filter(|(_, process)| process.victim).map(|(group, _)| *group);
    let whole: BTreeSet<_> = victims.filter(|group| of_locks.contains(group)).collect();
    let numbers: BTreeMap<_, _> = whole.into_iter().zip(0..).collect();
    let number = |group: usize| numbers.get(&group).copied().unwrap_or_default();
    let of_locks = locks.into_iter().map(|lock| number(groups.first(lock))).collect();
    (of_processes.into_iter().map(number).collect(), of_locks, numbers.len())
}

impl Deadlock {
    /// The deadlocks of this report, in its order. Nearly every report has one, and that stays as it is. Of several, each
    /// one gets its own ID, which is the same wherever somebody reads the report, and `classify` has to say what it is.
    pub fn separate(self, classify: impl Fn(&mut Self)) -> Vec<Self> {
        let (of_processes, of_locks, count) = deadlock_of_each(&self.processes, &self.resources);
        if count < 2 {
            return vec![self];
        }
        let mut parts: Vec<(Vec<_>, Vec<_>)> = vec![Default::default(); count];
        for (number, process) in of_processes.into_iter().zip(self.processes) {
            parts[number].0.push(process);
        }
        for (number, lock) in of_locks.into_iter().zip(self.resources) {
            parts[number].1.push(lock);
        }
        let deadlock = |(processes, locks): (Vec<DeadlockProcess>, Vec<_>)| {
            let named: BTreeSet<_> = processes.iter().map(|process| (&process.id, &process.session)).collect();
            let id = Digest::id(&(ONE_OF_A_REPORT, &self.id, named)).expect("texts always become JSON");
            let mut deadlock = Self::with_id(id, &self.source, self.at.clone(), processes, locks);
            classify(&mut deadlock);
            deadlock
        };
        parts.into_iter().map(deadlock).collect()
    }
}

#[cfg(test)]
mod tests;
