//! Work that starts again and again, such as a job. A failure after a success is news: somebody had repaired it.
use super::{HOURS_TO_COME_BACK, Moment};
use chrono::TimeDelta;
use culprit_model::{UtcInstant, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A failure after a success has an incident of its own if the failure before it was at least so long ago. Nobody has
/// measured this limit. It is less than a day, so a nightly job that fails, is repaired and fails again is told again. It is
/// longer than the pauses of a job that fails on and off: one that runs every minute could otherwise open hundreds of
/// incidents in a day.
const HOURS_ON_AND_OFF: i64 = 12;
/// So much failed work is remembered. Without its good runs the next failure still counts in the incident before it.
const MAX_FAILED_WORK: usize = 64;

/// What one row of a server says about work that starts again and again. The row of a failed run is an incident instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkRow {
    /// Whether it is the row that this work has in the server's list of all such work, whether it runs or not.
    pub is_listed: bool,
    pub went_well: Option<GoodRun>,
}

/// What a whole read says about the same work, except for its failures.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Work {
    pub is_listed: bool,
    pub went_well: Vec<GoodRun>,
}

impl Work {
    pub fn add(&mut self, row: WorkRow) {
        self.is_listed |= row.is_listed;
        self.went_well.extend(row.went_well);
    }
}

/// What one row of a server says about the good runs of some work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GoodRun {
    /// One of them. The server keeps the newest runs, so its list has all the ones after the oldest in it.
    Listed(Moment),
    /// The last one. `all_listed` says whether the list has the ones before it too.
    Last { at: Moment, all_listed: bool },
    /// It never went well.
    Never,
    /// The list has only the failures, and nothing else tells of the others.
    Unlisted,
}

impl GoodRun {
    pub(super) fn is_valid(&self) -> bool {
        self.at().is_none_or(Moment::is_valid)
    }

    fn at(&self) -> Option<&Moment> {
        match self {
            Self::Listed(at) | Self::Last { at, .. } => Some(at),
            Self::Never | Self::Unlisted => None,
        }
    }
}

/// Work that failed a short time ago, and whether it went well since. A server with many jobs has the good run of the
/// morning no longer in its list when the job fails in the next night.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct FailedWork {
    /// The digest of what the read covers. It stays the same after a restart.
    pub scope: String,
    /// The digest of the work, as its incident names it.
    pub work: String,
    /// The source that lists all such work.
    pub listed_in: String,
    /// The last failure that a read showed.
    pub failed: Moment,
    /// The first good run after it.
    pub went_well: Option<Moment>,
    /// The read that showed the failure first.
    pub read_at: UtcInstant,
}

impl FailedWork {
    pub(super) fn are_valid<'a>(mut all: impl Iterator<Item = &'a Self> + Clone) -> bool {
        all.clone().count() <= MAX_FAILED_WORK
            && all.all(|one| {
                let is_later = one.went_well.as_ref().is_none_or(|at| at.is_valid() && one.failed.mark < at.mark);
                valid_digest(&one.scope)
                    && valid_digest(&one.work)
                    && !one.listed_in.is_empty()
                    && one.failed.is_valid()
                    && is_later
            })
    }

    /// The good run after this failure, if a read showed one.
    pub(super) fn repaired<'a>(all: &'a [Self], scope: &str, work: &str, failed: &Moment) -> Option<&'a Moment> {
        let one = all.iter().find(|one| one.is_about(scope, work) && one.failed.mark == failed.mark)?;
        one.went_well.as_ref()
    }

    fn is_about(&self, scope: &str, work: &str) -> bool {
        self.scope == scope && self.work == work
    }

    /// This work failed again. Whatever went well before that says nothing any more. A failure that was long over by then
    /// has no incident in which the next one could count.
    pub(super) fn fail(all: &mut Vec<Self>, failure: Self) {
        let known = all.iter().find(|one| one.is_about(&failure.scope, &failure.work));
        let is_later = known.is_none_or(|one| one.failed.mark < failure.failed.mark);
        if is_later && !failure.failed.is_long_over(&failure.read_at) {
            all.retain(|one| !one.is_about(&failure.scope, &failure.work));
            all.push(failure);
        }
    }

    /// What the newest read of `scope` says about the work that failed before. Work that a complete list doesn't have any
    /// more was deleted. After [`HOURS_TO_COME_BACK`] the next failure has an incident of its own anyway. The ones that
    /// failed first go when there are too many. The next read shows them again, and they would otherwise take the place of
    /// a newer one.
    pub(super) fn follow<'a>(
        all: &mut Vec<Self>,
        scope: &str,
        at: &UtcInstant,
        has_all_of: impl Fn(&str) -> bool,
        seen: impl Fn(&str) -> Option<&'a Work>,
    ) {
        all.retain_mut(|one| {
            if at.datetime() - one.read_at.datetime() > TimeDelta::hours(HOURS_TO_COME_BACK) {
                return false;
            }
            if one.scope != scope {
                return true;
            }
            let work = seen(&one.work);
            if one.went_well.is_none() {
                let good = work.into_iter().flat_map(|work| &work.went_well).filter_map(GoodRun::at);
                let later = good.filter(|at| one.failed.mark < at.mark);
                one.went_well = later.min_by(|one, other| one.mark.cmp(&other.mark)).cloned();
            }
            work.is_some_and(|work| work.is_listed) || !has_all_of(&one.listed_in)
        });
        if let Some(too_many) = all.len().checked_sub(MAX_FAILED_WORK) {
            all.sort_by(|one, other| one.failed.mark.cmp(&other.failed.mark));
            all.drain(..too_many);
        }
    }
}

/// One read of work that can fail: its failures, the earliest first, and what is known of its good runs.
#[derive(Clone, Copy)]
pub(super) struct Runs<'a> {
    pub failed: &'a [Moment],
    pub went_well: &'a [GoodRun],
}

impl Runs<'_> {
    /// Whether it went well between these two failures. `None` if the server doesn't tell.
    fn went_well_between(&self, earlier: &Moment, later: &Moment) -> Option<bool> {
        let mut has_every_run = self.failed.iter().any(|failure| failure.mark == earlier.mark);
        for run in self.went_well {
            match run {
                GoodRun::Listed(at) | GoodRun::Last { at, .. } if earlier.mark < at.mark && at.mark < later.mark => {
                    return Some(true);
                }
                GoodRun::Listed(_) => {}
                GoodRun::Never => return Some(false),
                GoodRun::Last { at, .. } if at.mark <= earlier.mark => return Some(false),
                GoodRun::Last { all_listed, .. } => has_every_run &= all_listed,
                GoodRun::Unlisted => has_every_run = false,
            }
        }
        has_every_run.then_some(false)
    }

    /// Whether one of the failures in `later` is news, as the work had gone well since the failure before it and that one
    /// was long ago. `None` if nobody knows whether it had gone well. `known` is the last failure that was known, and
    /// `repaired` is a good run after it that an earlier read showed.
    pub(super) fn fail_after_a_success(
        &self,
        known: &Moment,
        repaired: Option<&Moment>,
        later: &[Moment],
    ) -> Option<bool> {
        let went_well = |earlier: &Moment, later: &Moment| {
            let was_seen = repaired.is_some_and(|at| earlier.mark < at.mark && at.mark < later.mark);
            if was_seen { Some(true) } else { self.went_well_between(earlier, later) }
        };
        let pairs = [known].into_iter().chain(later).zip(later);
        let apart = pairs.filter(|(earlier, later)| later.is_apart_from(earlier, HOURS_ON_AND_OFF));
        let answers: Vec<_> = apart.map(|(earlier, later)| went_well(earlier, later)).collect();
        if answers.contains(&Some(true)) { Some(true) } else { (!answers.contains(&None)).then_some(false) }
    }
}

#[cfg(test)]
mod tests;
