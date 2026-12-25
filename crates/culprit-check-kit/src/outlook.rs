//! Where something is going that can become full, such as a file or a sequence.
//!
//! A check says what it measured. How fast the number grows, and whether that's regular enough for a date, is decided
//! here from the days before it.

use crate::evidence::HOURS_PER_DAY;
use culprit_model::{
    EngineOwners, Severity,
    cause::CauseSubject,
    format,
    ledger::UtcHour,
    outlook::{Goes, LimitReading, Outlook},
    t,
    workload::PER_DAY_MIN_HOURS,
};
use std::collections::BTreeMap;

/// Nobody can say what happens in a month after watching for a day.
const LOOKS_AHEAD_TIMES: f64 = 3.0;
/// If one half of the time grew faster than the other by more than this, the growth has no date.
const MOST_UNEVEN: f64 = 3.0;
const DAYS_A_WEEK: f64 = 7.0;

/// How many limits of one check are kept for later scans.
const MOST_LIMITS: usize = 40;

/// The ones with the least room left. A database can have thousands of sequences.
pub(crate) fn fullest(mut read: Vec<LimitReading>) -> Vec<LimitReading> {
    read.retain(LimitReading::is_valid);
    let share = |reading: &LimitReading| reading.used / reading.room;
    read.sort_by(|one, other| share(other).total_cmp(&share(one)).then_with(|| one.limit.cmp(&other.limit)));
    read.truncate(MOST_LIMITS);
    read
}

/// What was read in an earlier hour, or at the end of an earlier day.
#[derive(Clone, Copy, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct EarlierLevel {
    pub at: UtcHour,
    pub last: f64,
    pub highest: f64,
}

/// What is known of the days before a scan. Without an entry, nobody has read this limit before.
#[derive(Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct EarlierLevels {
    now: UtcHour,
    /// The oldest first.
    levels: BTreeMap<CauseSubject, Vec<EarlierLevel>>,
}

/// If it goes on like this.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Course {
    /// The two halves of the watched time agree well enough for a date.
    Full {
        /// Days from now, at the speed of the faster and of the slower half.
        soonest: f64,
        latest: f64,
        per_day: f64,
        /// How many days the speed was measured over.
        watched_days: f64,
    },
    /// It grows, but not regularly, such as after one large load.
    Uneven { per_day: f64, watched_days: f64 },
    /// It doesn't grow, or it's full only after anybody has to know, or later than the watched time can tell.
    Steady,
    /// Too little was read to say anything.
    TooShort,
}

/// A limit that is reached so soon that somebody has to know.
#[derive(Clone, Debug, PartialEq)]
pub struct SoonFull {
    /// Nothing is wrong yet, so it's never high.
    pub severity: Severity,
    pub outlook: Outlook,
    soonest: f64,
    latest: f64,
    watched_days: f64,
}

impl SoonFull {
    fn new(course: Course, reading: &LimitReading, now: UtcHour) -> Option<Self> {
        let Course::Full { soonest, latest, per_day, watched_days } = course else { return None };
        let after = |days: f64| now.earlier(-((days * HOURS_PER_DAY) as i64)).start();
        let outlook = Outlook::ReachesLimit {
            from: after(soonest)?,
            until: after(latest)?,
            per_day,
            used: reading.used,
            room: reading.room,
            watched_days,
        };
        let is_near = soonest <= f64::from(reading.warn_days) / LOOKS_AHEAD_TIMES;
        let severity = if is_near { Severity::Medium } else { Severity::Low };
        Some(Self { severity, outlook, soonest, latest, watched_days })
    }

    /// The days until it's full, for a title.
    pub fn days(&self) -> String {
        // A few minutes more aren't another day.
        let tenths = |days: f64| (days * 10.0).round() / 10.0;
        let (soonest, latest) = (tenths(self.soonest).floor(), tenths(self.latest).ceil());
        if latest <= 1.0 {
            t!("check.outlook.days.within_one")
        } else if latest - soonest <= 1.0 {
            t!("check.outlook.days.about", n = latest, days = format::count(latest))
        } else {
            t!("check.outlook.days.between", soonest = format::count(soonest), latest = format::count(latest))
        }
    }

    /// How that is known.
    pub fn sentence(&self) -> String {
        let watched = self.watched_days.round().max(1.0);
        t!("check.outlook.sentence", days = self.days(), n = watched, watched = format::count(watched))
    }
}

impl EarlierLevels {
    pub fn new(now: UtcHour, mut levels: BTreeMap<CauseSubject, Vec<EarlierLevel>>) -> Self {
        for levels in levels.values_mut() {
            levels.retain(|level| level.at < now && level.last.is_finite() && level.highest.is_finite());
            levels.sort_by_key(|level| level.at);
        }
        Self { now, levels }
    }

    /// `None` if it isn't full soon, or if nobody can tell.
    pub fn soon_full(&self, reading: &LimitReading) -> Option<SoonFull> {
        SoonFull::new(self.course(reading), reading, self.now)
    }

    pub fn course(&self, reading: &LimitReading) -> Course {
        let Some(before) = self.levels.get(&reading.limit).filter(|_| reading.is_valid()) else {
            return Course::TooShort;
        };
        let warn_days = f64::from(reading.warn_days);
        // What happened longer ago isn't needed for a date within the warning time. In whole weeks, because a weekend
        // more or less would change the speed.
        let weeks = (warn_days / LOOKS_AHEAD_TIMES / DAYS_A_WEEK).ceil();
        let first = self.now.earlier((weeks * DAYS_A_WEEK * HOURS_PER_DAY) as i64);
        let before = before.iter().filter(|level| level.at >= first);
        let points: Vec<_> = match reading.goes {
            Goes::Up => {
                let points = before.map(|level| (level.at.0 as f64, level.last));
                points.chain([(self.now.0 as f64, reading.used)]).collect()
            }
            Goes::UpAndDown => highest_of_each_day(before.copied(), self.now),
        };
        let highest = points.last().map_or(reading.used, |last| last.1.max(reading.used));
        course(&points, (reading.room - highest).max(0.0), warn_days)
    }
}

/// Today isn't over, so its highest value may still come.
fn highest_of_each_day(before: impl Iterator<Item = EarlierLevel>, now: UtcHour) -> Vec<(f64, f64)> {
    let mut days = BTreeMap::new();
    for level in before {
        let day = level.at.in_day().0;
        let highest = days.entry(day).or_insert(level.highest);
        *highest = level.highest.max(*highest);
    }
    days.remove(&now.in_day().0);
    days.into_iter().map(|(day, highest)| ((day.0 * HOURS_PER_DAY as i64) as f64, highest)).collect()
}

/// `points` are hours and values, the oldest first.
fn course(points: &[(f64, f64)], left: f64, warn_days: f64) -> Course {
    let (Some(&first), Some(&last)) = (points.first(), points.last()) else { return Course::TooShort };
    let hours = last.0 - first.0;
    if hours < PER_DAY_MIN_HOURS {
        return Course::TooShort;
    }
    // Without a reading near the middle, nobody knows whether it grew all the time or in one step.
    let middle = first.0 + hours / 2.0;
    let near = |point: &&(f64, f64)| (point.0 - middle).abs();
    let Some(&half) = points.iter().min_by(|one, other| near(one).total_cmp(&near(other))) else {
        return Course::TooShort;
    };
    if near(&&half) > hours / 4.0 {
        return Course::TooShort;
    }
    let per_day = |from: (f64, f64), until: (f64, f64)| (until.1 - from.1) / (until.0 - from.0) * HOURS_PER_DAY;
    let (whole, one, other) = (per_day(first, last), per_day(first, half), per_day(half, last));
    let watched_days = hours / HOURS_PER_DAY;
    if whole <= 0.0 || left / whole > warn_days.min(watched_days * LOOKS_AHEAD_TIMES) {
        return Course::Steady;
    }
    let (slower, faster) = (one.min(other), one.max(other));
    if slower <= 0.0 || faster > slower * MOST_UNEVEN {
        return Course::Uneven { per_day: whole, watched_days };
    }
    Course::Full { soonest: left / faster, latest: left / slower, per_day: whole, watched_days }
}

#[cfg(test)]
mod tests;
