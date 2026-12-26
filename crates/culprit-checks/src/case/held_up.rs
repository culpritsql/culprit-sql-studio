//! Who held up the statement of a finding. The measurements of an hour only say that it waited. A poll of that hour can
//! have seen it wait, and then it also saw for whom.
use super::{Case, Role};
use culprit_model::{
    Counter, NativeQueryIdentity, Result, WaitClass,
    finding::FindingStatement,
    i18n::{Message, MessageValue},
    message,
    workload::share::WorkMeasure,
};
use culprit_protocol::{
    blocking::SeenWait,
    derived_diagnosis::{
        participants::{DerivedHistoryMatch as History, DerivedParticipant, DerivedParticipants},
        responsibility::Responsibility,
    },
};
use std::cmp::Reverse;

/// So many of the waits that were seen go into one finding.
const MOST_WAITS: usize = 3;
/// With so much of its time in locks, they are what made it slow.
const MOSTLY_LOCKS: f64 = 0.5;

/// The waits of one statement among everything that the polls of its hour saw.
#[derive(Default)]
pub(super) struct HeldUp<'a> {
    /// The one in which it had waited longest comes first.
    waits: Vec<(Option<Counter>, &'a SeenWait)>,
}

impl<'a> HeldUp<'a> {
    /// `seen` already says which recorded query each participant was running. Queries that only have the same hash don't
    /// count, because they can be other statements.
    pub(super) fn of(queries: &[&NativeQueryIdentity], seen: &'a [SeenWait]) -> Self {
        let mut waits: Vec<_> = seen
            .iter()
            .filter_map(|wait| {
                let took_part = wait.taken.entries.iter().filter(|entry| entry.is(Role::Affected));
                let waited = took_part.filter(|entry| was_running(entry, queries));
                Some((waited.map(|entry| waited_ms(&wait.taken, entry)).max()?, wait))
            })
            .collect();
        waits.sort_by(|(one, first), (other, second)| (Reverse(one), &first.at).cmp(&(Reverse(other), &second.at)));
        Self { waits }
    }

    /// The finding is about its own statement. So of those who held it up, only as many are added as leave the statement
    /// in the case the way it is.
    pub(super) fn add_to(&self, case: Case, rule: Responsibility) -> Result<(Case, Option<Message>)> {
        let alone = case.clone().judge(rule).participants;
        let is_kept = |judged: &DerivedParticipants| {
            alone.entries.iter().all(|own| judged.entries.iter().any(|entry| entry.statements == own.statements))
        };
        for count in (1..=self.waits.len().min(MOST_WAITS)).rev() {
            let mut with_blockers = case.clone();
            for (_, wait) in &self.waits[..count] {
                with_blockers.merge(wait.taken.clone())?;
            }
            if is_kept(&with_blockers.clone().judge(rule).participants) {
                return Ok((with_blockers, Some(self.sentence())));
            }
        }
        Ok((case, None))
    }

    /// The polls see only a few of the waits of an hour.
    fn sentence(&self) -> Message {
        let polls = self.waits.len();
        let count = MessageValue::Count(polls as f64);
        let longest = self.waits.first().and_then(|(longest, _)| *longest);
        let seen = match longest {
            Some(longest) => message!(
                "view.case.seen_waiting_for",
                n = polls,
                count = count,
                longest = MessageValue::Duration(longest.get() as f64)
            ),
            None => message!("view.case.seen_waiting", n = polls, count = count),
        };
        Message::paragraph(vec![seen, message!("view.case.seen_waiting.others")])
    }
}

/// Whether waits for locks are what made the statement stand out.
pub(super) fn waited_for_locks(recorded: &FindingStatement) -> bool {
    let locks = WorkMeasure::Wait { class: WaitClass::Lock };
    let work = recorded.statement.work();
    let waited = work.elapsed_ms.zip(work.amount(locks));
    recorded.shares.iter().any(|share| share.measure == locks)
        || waited.is_some_and(|(elapsed, waited)| waited > elapsed * MOSTLY_LOCKS)
}

fn was_running(entry: &DerivedParticipant, queries: &[&NativeQueryIdentity]) -> bool {
    entry.statements.iter().any(
        |known| matches!(&known.statement().history, Some(History::Exact { query, .. }) if queries.contains(&query)),
    )
}

fn waited_ms(taken: &DerivedParticipants, entry: &DerivedParticipant) -> Option<Counter> {
    let edges = taken.edges.iter().filter(|edge| edge.waiter == entry.id()).filter_map(|edge| edge.elapsed_ms);
    let waits = entry.sightings.iter().filter_map(|sighting| sighting.wait.as_ref()?.elapsed_ms);
    edges.chain(waits).max()
}

#[cfg(test)]
mod tests;
