//! Who had memory for queries while a request waited for some. A poll and the reading after it show this with numbers of
//! their own, and both are judged here.
use culprit_model::{
    Counter, NativeIdentity, coverage::QueryMemoryGap, derived_diagnosis::DerivedParticipantRole as Role,
};
use culprit_protocol::{
    activity::QueryMemory,
    derived_diagnosis::participants::{
        DerivedEndCount, DerivedHolding, DerivedParticipant, DerivedParticipants, DerivedStatementSupport, DerivedWhen,
        HeldAmount, HeldUnit,
    },
};
use std::collections::BTreeMap;

/// What one request had of the memory for which another one waited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    held: HeldAmount,
    is_concluded: bool,
    waits_for_client: bool,
    of_shown_statement: bool,
}

impl Reservation {
    /// `None` if it had none in this queue. Requests in other queues don't compete for the same memory. `total` is all
    /// that the queue has given out or could still give, if the read says it.
    pub fn of(awaited: &NativeIdentity, queries: &[QueryMemory], total: Option<Counter>) -> Option<Self> {
        let amount = QueryMemory::reserved_in(queries, awaited);
        let held = HeldAmount::new(amount, total, HeldUnit::Bytes);
        let is_concluded = QueryMemory::is_concluded_in(queries, awaited);
        (amount.get() > 0).then_some(Self { held, is_concluded, waits_for_client: false, of_shown_statement: false })
    }

    /// Whether it stands still until its client takes rows. Nothing that it does will then give the memory back.
    pub fn waiting_for_client(self, waits_for_client: bool) -> Self {
        Self { waits_for_client, ..self }
    }

    /// Whether the statement that is shown with it is the one that has the memory. Not every read can tell.
    pub fn of_shown_statement(self, of_shown_statement: bool) -> Self {
        Self { of_shown_statement, ..self }
    }

    pub fn held(&self) -> &HeldAmount {
        &self.held
    }

    /// Whoever has a part of it contributed to the shortage. Whoever only keeps it holds the others up.
    pub fn roles(&self) -> &'static [Role] {
        if self.waits_for_client { &[Role::Contributor, Role::Holder] } else { &[Role::Contributor] }
    }

    /// Adds what it had to somebody who is shown with these roles.
    pub fn show_on(&self, seen: DerivedParticipant) -> DerivedParticipant {
        let had = if self.is_concluded { DerivedHolding::Concluded } else { DerivedHolding::Measured };
        let seen = seen.holding(had(self.held.clone()));
        if self.of_shown_statement { seen.supported(&DerivedStatementSupport::HeldScarceResource) } else { seen }
    }
}

/// The queue in which a request waits. If the server doesn't say it, only one can be meant: the one queue in which some
/// wait while others have memory. With two of them nobody knows it.
pub fn awaited_queue<'q>(
    own: &'q [QueryMemory],
    everybody: impl IntoIterator<Item = &'q [QueryMemory]>,
) -> Option<&'q NativeIdentity> {
    if let Some(queue) = QueryMemory::awaited_queue(own) {
        return Some(queue);
    }
    let mut seen = BTreeMap::<&NativeIdentity, [bool; 2]>::new();
    for query in everybody.into_iter().flatten() {
        let Some(queue) = query.queue_identity() else { continue };
        let [has_waiters, has_holders] = seen.entry(queue).or_default();
        *(if query.waits() { has_waiters } else { has_holders }) = true;
    }
    let mut contended = seen.into_iter().filter(|(_, both)| *both == [true; 2]).map(|(queue, _)| queue);
    contended.next().filter(|_| contended.next().is_none())
}

/// How much somebody can have had of the memory that others wait for. Memory of a queue that nobody knows counts, and all
/// of it does if the awaited one isn't known.
pub fn had_at_most(awaited: Option<&NativeIdentity>, queries: &[QueryMemory]) -> Counter {
    let can_be_meant =
        |query: &&QueryMemory| awaited.is_none() || query.queue.is_none() || query.queue_identity() == awaited;
    QueryMemory::of_all(queries.iter().filter(can_be_meant))
}

/// Everybody who had memory in one queue at one look.
pub struct Having<'a> {
    pub when: DerivedWhen,
    pub awaited: &'a NativeIdentity,
    pub listed: Vec<&'a Reservation>,
    /// Those for whom the case has no room.
    pub left_out: Vec<&'a Reservation>,
    /// Knows those whom the read only counted.
    pub gap: Option<&'a QueryMemoryGap>,
}

impl Having<'_> {
    /// Says beside the list how many there were in each role. Nothing if everybody is listed.
    pub fn count_in(&self, taken: &mut DerivedParticipants) {
        let mut counted = self.counts();
        counted.retain(|counted| taken.lists_a_part_of(counted));
        taken.counted_ends = counted;
    }

    fn counts(&self) -> Vec<DerivedEndCount> {
        let Self { when, awaited, listed, left_out, gap } = self;
        let unlisted = gap.and_then(|gap| gap.unlisted_in(awaited));
        let at_least = gap.is_some_and(QueryMemoryGap::is_least);
        let count = |role: Role| {
            // Of those whom the read only counted, nobody knows whether they wait for their client.
            let unlisted = unlisted.filter(|_| role == Role::Contributor);
            let had = |some: &[&Reservation]| -> Vec<HeldAmount> {
                some.iter().filter(|one| one.roles().contains(&role)).map(|one| one.held.clone()).collect()
            };
            let (listed, left_out) = (had(listed), had(left_out));
            if left_out.is_empty() && unlisted.is_none() {
                return None;
            }
            let total = listed.iter().chain(&left_out).find_map(|held| held.total);
            let known = listed.iter().chain(&left_out).map(|held| held.amount.get());
            let bytes = known.chain(unlisted.map(|unlisted| unlisted.reserved_bytes.get()));
            let bytes = Counter::new(bytes.fold(0, u64::saturating_add));
            let most = left_out.iter().map(|held| held.amount).chain(unlisted.map(|unlisted| unlisted.most_each)).max();
            let requests = u32::try_from(listed.len() + left_out.len()).unwrap_or(u32::MAX);
            Some(DerivedEndCount {
                when: when.clone(),
                role,
                count: requests.saturating_add(unlisted.map_or(0, |unlisted| unlisted.requests)),
                together: Some(HeldAmount::new(bytes, total, HeldUnit::Bytes)),
                at_least,
                // Somebody whom not even the list of the server has can have had more than all of these.
                most_unlisted: most.filter(|_| !at_least),
            })
        };
        [Role::Contributor, Role::Holder].into_iter().filter_map(count).collect()
    }
}

#[cfg(test)]
mod tests;
