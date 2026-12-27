//! How many were the end of a wait at one look, and what they had together. They are counted before the list is cut, so an
//! answer about 160 sessions says 160, however few of them it lists.
use super::{Case, DerivedParticipant, Role, holders::held_at};
use culprit_model::Counter;
use culprit_protocol::derived_diagnosis::participants::{DerivedEndCount, DerivedWhen, HeldAmount, MAX_END_COUNTS};
use std::cmp::Reverse;

impl Case {
    /// Has to come before the list is cut. An answer that is made again no longer has everybody whom the one before it
    /// counted, so of the same look the larger number stays.
    pub(super) fn count_ends(&mut self) {
        let mut found: Vec<(&DerivedWhen, Role, Vec<&DerivedParticipant>)> = Vec::new();
        for (entry, when, role) in self.places_of_ends().filter(|(_, when, role)| can_be_counted(when, *role)) {
            match found.iter_mut().find(|(at, had, _)| *at == when && *had == role) {
                Some((_, _, ends)) => ends.push(entry),
                None => found.push((when, role, vec![entry])),
            }
        }
        let counted = found.into_iter().map(|(when, role, ends)| DerivedEndCount {
            when: when.clone(),
            role,
            count: u32::try_from(ends.len()).unwrap_or(u32::MAX),
            together: held_together(&ends, when),
            at_least: false,
            most_unlisted: None,
        });
        let counted: Vec<_> = counted.collect();
        counted.into_iter().for_each(|counted| self.keep_end_count(counted));
        let known = &mut self.participants.counted_ends;
        known.sort_by_key(|known| Reverse(known.count));
        known.truncate(MAX_END_COUNTS);
    }

    pub(super) fn keep_end_count(&mut self, counted: DerivedEndCount) {
        let known = &mut self.participants.counted_ends;
        match known.iter_mut().find(|known| known.when == counted.when && known.role == counted.role) {
            Some(known) if known.count >= counted.count => {}
            Some(known) => *known = counted,
            None => known.push(counted),
        }
    }

    /// If everybody is listed, nobody needs a number beside the list.
    pub(super) fn forget_end_counts_of_whole_lists(&mut self) {
        let mut counted = std::mem::take(&mut self.participants.counted_ends);
        counted.retain(|counted| self.participants.lists_a_part_of(counted));
        self.participants.counted_ends = counted;
    }

    /// `None` if all of them are listed.
    pub(super) fn end_count(&self, role: Role, when: &DerivedWhen) -> Option<&DerivedEndCount> {
        self.participants.counted_ends.iter().find(|counted| counted.role == role && counted.when == *when)
    }
}

/// Two unknown times can be different ones. And whoever waits in a ring belongs to that ring only, not to all of a look.
fn can_be_counted(when: &DerivedWhen, role: Role) -> bool {
    *when != DerivedWhen::Unknown && role != Role::IntermediateBlocker
}

/// What they had together of what ran short at that look. `None` if that isn't known of each of them.
pub(super) fn held_together(ends: &[&DerivedParticipant], when: &DerivedWhen) -> Option<HeldAmount> {
    let DerivedWhen::Look { at } = when else { return None };
    let held = ends.iter().map(|entry| held_at(entry, at)).collect::<Option<Vec<_>>>()?;
    let first = held.first().filter(|first| held.iter().all(|held| held.unit == first.unit))?;
    let together = held.iter().map(|held| held.amount.get()).fold(0, u64::saturating_add);
    Some(HeldAmount::new(Counter::new(together), first.total, first.unit))
}

#[cfg(test)]
mod tests;
