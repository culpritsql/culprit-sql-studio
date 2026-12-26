//! Many can have a part of what ran short. A few with much of it are the ones to look at. The many beside them with very
//! little are counted in one line, because each of them alone could give back next to nothing.
use super::{Case, DerivedParticipant, Role};
use culprit_model::Counter;
use culprit_protocol::derived_diagnosis::participants::{
    DerivedHolding, DerivedParticipants, DerivedSighting, DerivedSmallHolders, DerivedWhen, HeldAmount,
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

impl Case {
    /// Each moment is judged for itself: the same request can be the largest holder at one and a small one at the next.
    pub(super) fn set_small_holders_apart(&mut self) {
        let seen = self.participants.entries.iter().flat_map(|entry| &entry.sightings);
        let looks: BTreeSet<_> =
            seen.filter(|seen| measured(seen).is_some()).map(|seen| seen.observed_at.clone()).collect();
        for at in looks {
            let Some(SmallHolders { places, line }) = small_holders(&self.participants, &at) else { continue };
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

/// Two readings of the same moment: the larger amount, and any amount before none.
pub(super) fn more_of(known: Option<DerivedHolding>, later: Option<DerivedHolding>) -> Option<DerivedHolding> {
    let amount = |held: &Option<DerivedHolding>| held.as_ref()?.measured().map(|held| held.amount);
    if known.is_none() || amount(&later) > amount(&known) { later } else { known }
}

/// `None` if nobody stands out: all have about the same, or the many small ones have more than the few large ones.
fn small_holders(case: &DerivedParticipants, at: &str) -> Option<SmallHolders> {
    let held: Vec<_> =
        case.entries.iter().enumerate().filter_map(|(place, entry)| Some((place, held_at(entry, at)?))).collect();
    let (_, largest) = held.iter().max_by_key(|(_, held)| held.amount)?;
    let of_the_same = held.iter().filter(|(_, held)| held.unit == largest.unit);
    let (small, large): (Vec<_>, Vec<_>) =
        of_the_same.partition(|(_, held)| held.amount.get().saturating_mul(SMALL_PART) < largest.amount.get());
    let most_each = small.iter().map(|(_, held)| held.amount).max()?;
    let sum =
        |some: &[(usize, &HeldAmount)]| some.iter().map(|(_, held)| held.amount.get()).fold(0_u64, u64::saturating_add);
    let together = sum(&small);
    (together < sum(&large)).then(|| SmallHolders {
        places: small.iter().map(|(place, _)| *place).collect(),
        line: DerivedSmallHolders {
            observed_at: at.to_owned(),
            holders: u32::try_from(small.len()).unwrap_or(u32::MAX),
            most_each,
            together: HeldAmount::new(Counter::new(together), largest.total, largest.unit),
        },
    })
}

#[cfg(test)]
pub(super) mod tests;
