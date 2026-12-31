//! Many can have a part of what ran short. A few with much of it are the ones to look at. The many beside them with very
//! little are counted in one line, because each of them alone could give back next to nothing.
use super::{Case, DerivedParticipant, Role};
use culprit_model::Counter;
use culprit_protocol::derived_diagnosis::participants::{
    DerivedEndCount, DerivedHolding, DerivedParticipants, DerivedSighting, DerivedSmallHolders, DerivedWhen, HeldAmount,
};
use std::collections::BTreeSet;

/// Whoever had less than this part of what the largest holder had doesn't stand out beside it: a tenth.
///
/// This limit, and the one that the large ones need more than all small ones together, come from a single storm on a test
/// server, on 26 December 2026: 137 requests shared 1,045 MB. Two had 312 MB each, 135 had 3 MB each, and those had about
/// 40% together. The next real case can correct both. Add it to the tests beside that storm.
const SMALL_PART: u64 = 10;

/// The places of those who had only little at one moment, and what they had together.
struct SmallHolders {
    places: Vec<usize>,
    line: DerivedSmallHolders,
}

/// Those whom a read counted at one moment and didn't list.
struct Unlisted {
    holders: u32,
    amount: u64,
    most_each: Counter,
}

impl Case {
    /// Each moment is judged for itself: the same request can be the largest holder at one and a small one at the next.
    pub(super) fn set_small_holders_apart(&mut self) {
        let seen = self.participants.entries.iter().flat_map(|entry| &entry.sightings);
        let looks: BTreeSet<_> =
            seen.filter(|seen| measured(seen).is_some()).map(|seen| seen.observed_at.clone()).collect();
        for at in looks {
            let Some(SmallHolders { places, line }) = small_holders(&self.participants, &at) else { continue };
            self.count_without(&places, &line, &at);
            for place in places {
                for then in self.participants.entries[place].roles.iter_mut().filter(|then| then.when.is_look_at(&at)) {
                    let before = then.roles.len();
                    then.roles.retain(|role| !matches!(role, Role::Holder | Role::Contributor));
                    if then.roles.len() < before {
                        then.roles.insert(Role::Context);
                    }
                }
            }
            self.keep_small_holders(line);
        }
    }

    /// Whoever is told in the line of the small ones is no longer one of those who stand out.
    fn count_without(&mut self, places: &[usize], line: &DerivedSmallHolders, at: &str) {
        let entries = &self.participants.entries;
        self.participants.counted_ends.retain_mut(|counted| {
            if !counted.when.is_look_at(at) {
                return true;
            }
            // Nobody but the small ones was left out of the list.
            if counted.most_unlisted.is_some_and(|most| most <= line.most_each) {
                return false;
            }
            for entry in places.iter().map(|place| &entries[*place]) {
                if entry.roles.iter().any(|then| then.when.is_look_at(at) && then.roles.contains(&counted.role)) {
                    counted.count = counted.count.saturating_sub(1);
                    let held = held_at(entry, at).map_or(0, |held| held.amount.get());
                    if let Some(all) = &mut counted.together {
                        all.amount = Counter::new(all.amount.get().saturating_sub(held));
                    }
                }
            }
            true
        });
    }

    /// The latest look counts. An answer that is made again no longer has everybody whom it counted, so of the same look
    /// the larger number stays.
    pub(super) fn keep_small_holders(&mut self, line: DerivedSmallHolders) {
        let known = &mut self.participants.small_holders;
        let at = |line: &DerivedSmallHolders| DerivedWhen::look(&line.observed_at);
        let says_more =
            |known: &DerivedSmallHolders| at(&line).in_order(&at(known)).then(line.holders.cmp(&known.holders)).is_gt();
        if known.as_ref().is_none_or(says_more) {
            *known = Some(line);
        }
    }
}

fn measured(seen: &DerivedSighting) -> Option<&HeldAmount> {
    seen.held.as_ref().and_then(DerivedHolding::measured)
}

/// What it had at one look.
pub(super) fn held_at<'c>(entry: &'c DerivedParticipant, at: &str) -> Option<&'c HeldAmount> {
    entry.sightings.iter().filter(|seen| seen.observed_at == at).find_map(measured)
}

/// The most that it had at any look. `None` if nobody measured it.
pub(super) fn most_held(entry: &DerivedParticipant) -> Option<Counter> {
    entry.sightings.iter().filter_map(measured).map(|held| held.amount).max()
}

/// Whether it's only likely that what it had then was part of what ran short.
pub(super) fn had_it_likely(entry: &DerivedParticipant, when: &DerivedWhen) -> bool {
    held_then(entry, when).any(|held| matches!(held, DerivedHolding::Concluded(_)))
}

/// Whether all that speaks against it is that it was at work on the same object then.
pub(super) fn was_on_affected_object(entry: &DerivedParticipant, when: &DerivedWhen) -> bool {
    held_then(entry, when).any(|held| *held == DerivedHolding::OnAffectedObject)
}

fn held_then<'c>(entry: &'c DerivedParticipant, when: &DerivedWhen) -> impl Iterator<Item = &'c DerivedHolding> {
    let then = entry.sightings.iter().filter(|seen| when.is_look_at(&seen.observed_at));
    then.filter_map(|seen| seen.held.as_ref())
}

/// Two readings of the same moment: what the server itself named before what follows from something else, then the larger
/// amount, and any amount before none.
pub(super) fn more_of(known: Option<DerivedHolding>, later: Option<DerivedHolding>) -> Option<DerivedHolding> {
    let strength = |held: &Option<DerivedHolding>| {
        let held = held.as_ref()?;
        let is_named = matches!(held, DerivedHolding::Measured(_));
        Some((is_named, held.measured().map(|held| held.amount)))
    };
    if strength(&later) > strength(&known) { later } else { known }
}

/// `None` if everybody is listed, or if nobody knows how much those who aren't could have.
fn unlisted(case: &DerivedParticipants, at: &str) -> Option<Unlisted> {
    let of_look = |counted: &&DerivedEndCount| counted.when.is_look_at(at) && counted.role == Role::Contributor;
    let counted = case.counted_ends.iter().find(of_look)?;
    let (all, most_each) = (counted.together.as_ref()?, counted.most_unlisted?);
    let is_counted = |entry: &&DerivedParticipant| {
        entry.roles.iter().any(|then| then.when.is_look_at(at) && then.roles.contains(&counted.role))
    };
    let listed = case.entries.iter().filter(is_counted);
    let listed: Vec<_> = listed.filter_map(|entry| held_at(entry, at)).map(|held| held.amount.get()).collect();
    let amount = all.amount.get().checked_sub(listed.iter().copied().fold(0, u64::saturating_add))?;
    Some(Unlisted { holders: counted.count.checked_sub(u32::try_from(listed.len()).ok()?)?, amount, most_each })
}

/// `None` if nobody stands out: all have about the same, or the many small ones have more than the few large ones.
fn small_holders(case: &DerivedParticipants, at: &str) -> Option<SmallHolders> {
    let held: Vec<_> =
        case.entries.iter().enumerate().filter_map(|(place, entry)| Some((place, held_at(entry, at)?))).collect();
    let (_, largest) = held.iter().max_by_key(|(_, held)| held.amount)?;
    let is_small = |amount: Counter| amount.get().saturating_mul(SMALL_PART) < largest.amount.get();
    let of_the_same = held.iter().filter(|(_, held)| held.unit == largest.unit);
    let (small, large): (Vec<_>, Vec<_>) = of_the_same.partition(|(_, held)| is_small(held.amount));
    let (small_unlisted, large_unlisted) = match unlisted(case, at) {
        Some(unlisted) if is_small(unlisted.most_each) => (Some(unlisted), None),
        unlisted => (None, unlisted),
    };
    let most_each = small.iter().map(|(_, held)| held.amount).chain(small_unlisted.as_ref().map(|one| one.most_each));
    let most_each = most_each.max()?;
    let sum = |some: &[(usize, &HeldAmount)], unlisted: Option<&Unlisted>| {
        let listed = some.iter().map(|(_, held)| held.amount.get());
        listed.chain(unlisted.map(|unlisted| unlisted.amount)).fold(0_u64, u64::saturating_add)
    };
    let together = sum(&small, small_unlisted.as_ref());
    let holders = u32::try_from(small.len()).unwrap_or(u32::MAX);
    (together < sum(&large, large_unlisted.as_ref())).then(|| SmallHolders {
        places: small.iter().map(|(place, _)| *place).collect(),
        line: DerivedSmallHolders {
            observed_at: at.to_owned(),
            holders: holders.saturating_add(small_unlisted.map_or(0, |unlisted| unlisted.holders)),
            most_each,
            together: HeldAmount::new(Counter::new(together), largest.total, largest.unit),
        },
    })
}

#[cfg(test)]
pub(super) mod tests;
