//! A trouble that takes several of the same within a short time. The next read can bring only what is new in the log, so
//! the ones that weren't enough yet are remembered until then.
use super::{HOURS_TO_COME_BACK, Moment, moments::in_order};
use chrono::TimeDelta;
use culprit_model::{UtcInstant, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// So many kinds of trouble are remembered. Without its first moments a trouble only takes longer to open an incident.
const MAX_SELDOM: usize = 64;
/// No limit asks for more of the same.
const MAX_TIMES: usize = 16;

/// So many of the same, all of them within so many hours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Often {
    times: usize,
    hours: i64,
}

impl Often {
    pub const fn new(times: usize, hours: i64) -> Self {
        assert!(times > 1 && times <= MAX_TIMES && hours > 0 && hours < HOURS_TO_COME_BACK);
        Self { times, hours }
    }

    pub const fn times(self) -> usize {
        self.times
    }

    /// `moments` has the earliest first. If nobody knows when two of them were, they count as close to each other.
    pub(super) fn is_reached_by(self, moments: &[Moment]) -> bool {
        moments.windows(self.times).any(|these| !these[self.times - 1].is_apart_from(&these[0], self.hours))
    }

    /// The ones that can still open an incident together with later ones.
    fn recent(self, moments: &[Moment]) -> &[Moment] {
        let Some(last) = moments.last() else { return moments };
        let first = moments.iter().position(|moment| !last.is_apart_from(moment, self.hours));
        &moments[first.unwrap_or_default().max(moments.len().saturating_sub(self.times - 1))..]
    }
}

/// What happened a few times in a log, and not often enough for an incident.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Seldom {
    /// The digest of what the read covers. It stays the same after a restart.
    pub scope: String,
    /// The digest of the trouble, as its incident would name it.
    pub trouble: String,
    /// The earliest first.
    pub moments: Vec<Moment>,
    /// The read that showed the last one first.
    pub read_at: UtcInstant,
}

impl Seldom {
    pub(super) fn are_valid<'a>(mut all: impl Iterator<Item = &'a Self> + Clone) -> bool {
        all.clone().count() <= MAX_SELDOM
            && all.all(|one| {
                valid_digest(&one.scope)
                    && valid_digest(&one.trouble)
                    && (1..MAX_TIMES).contains(&one.moments.len())
                    && one.moments.iter().all(Moment::is_valid)
                    && one.moments.is_sorted_by(|earlier, later| earlier.mark < later.mark)
            })
    }

    fn is_about(&self, scope: &str, trouble: &str) -> bool {
        self.scope == scope && self.trouble == trouble
    }

    /// What a read shows of a trouble, together with what the reads before it left. The second value says whether the read
    /// may lack some in between, because it shows none of those.
    pub(super) fn joined(all: &[Self], scope: &str, trouble: &str, found: &[Moment]) -> (Vec<Moment>, bool) {
        let known = all.iter().find(|one| one.is_about(scope, trouble)).map_or(&[][..], |one| &one.moments);
        let joined = in_order(known.iter().chain(found).cloned().collect());
        let shows_none_of_them = joined.len() == known.len() + found.len();
        (joined, shows_none_of_them)
    }

    /// It has happened too seldom so far, with these moments.
    pub(super) fn remember(all: &mut Vec<Self>, often: Often, seldom: Self) {
        let moments = often.recent(&seldom.moments).to_vec();
        let known = all.iter().position(|one| one.is_about(&seldom.scope, &seldom.trouble)).map(|at| all.remove(at));
        let same = known.filter(|one| one.moments.last() == moments.last());
        let read_at = same.map_or(seldom.read_at, |one| one.read_at);
        if !moments.is_empty() {
            all.push(Self { moments, read_at, ..seldom });
        }
    }

    /// An incident counts them now.
    pub(super) fn forget(all: &mut Vec<Self>, scope: &str, trouble: &str) {
        all.retain(|one| !one.is_about(scope, trouble));
    }

    /// A log can come hours late, after a pause of the collector. The ones that were read first go when there are too many.
    pub(super) fn follow(all: &mut Vec<Self>, at: &UtcInstant) {
        all.retain(|one| at.datetime() - one.read_at.datetime() <= TimeDelta::hours(HOURS_TO_COME_BACK));
        if let Some(too_many) = all.len().checked_sub(MAX_SELDOM) {
            all.sort_by(|one, other| (&one.read_at, &one.trouble).cmp(&(&other.read_at, &other.trouble)));
            all.drain(..too_many);
        }
    }
}

#[cfg(test)]
mod tests;
