//! Sessions that wait for each other in a ring. A deadlock is one, and nobody in it is the head.
//!
//! Each of them asked for something that the next one had. So the statement that waited is one part of the ring, no matter
//! whom the server rolled back. Which statement got the other lock is another question, and a ring doesn't answer it.
use super::{Case, DerivedStatement, DerivedStatementSupport, DerivedWaitEdge, Statement};
use std::collections::BTreeSet;

impl Case {
    /// The moment at which the waits lead from this participant back to it.
    pub(super) fn ring_at(&self, id: &str) -> Option<&str> {
        let edges = &self.participants.edges;
        edges.iter().filter(|edge| edge.waiter == id).map(|edge| edge.observed_at.as_str()).find(|at| {
            let next = |of: &str| -> Vec<&str> {
                let waits = edges.iter().filter(|edge| edge.waiter == of && edge.observed_at == *at);
                waits.filter_map(DerivedWaitEdge::blocker_id).collect()
            };
            let mut seen = BTreeSet::new();
            let mut ahead = next(id);
            while let Some(one) = ahead.pop() {
                if one == id {
                    return true;
                }
                if seen.insert(one) {
                    ahead.extend(next(one));
                }
            }
            false
        })
    }

    /// What each member of a ring waited with becomes a candidate.
    pub(super) fn judge_rings(&mut self) {
        let rings: Vec<_> =
            self.participants.entries.iter().map(|entry| self.ring_at(entry.id()).map(str::to_owned)).collect();
        for (entry, at) in self.participants.entries.iter_mut().zip(rings) {
            let Some(at) = at else { continue };
            let waited = |statement: &DerivedStatement| statement.observed_at.as_deref() == Some(at.as_str());
            for known in &mut entry.statements {
                let ran = match known {
                    Statement::Suffered { statement } | Statement::Current { statement } if waited(statement) => {
                        statement.clone()
                    }
                    _ => continue,
                };
                let support = vec![DerivedStatementSupport::WaitedInRing];
                *known = Statement::Supported { statement: ran, support };
            }
        }
    }
}

#[cfg(test)]
mod tests;
