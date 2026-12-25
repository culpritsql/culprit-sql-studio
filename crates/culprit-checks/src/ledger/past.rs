//! What a statement did hour by hour before the hour that is judged, and which of these hours were normal for it.
//!
//! The hours of an incident aren't what it usually needs, so nothing is compared with them. The pages themselves say
//! which hours they were. So a second analysis of the same hour finds the same ones, whatever became of the incident.
use super::{
    HeavyHour, Ledger,
    heavy_hour::{QuietHours, Weight, incident_measures},
    schedule::{is_same_schedule, run_since, started_the_day_before},
};
use culprit_model::{
    ledger::{LedgerKey, LedgerMeasure, NotRead, Reading, UtcHour},
    workload::share::{EarlierHours, HourCompared},
};
use std::collections::{BTreeMap, BTreeSet};

/// One number of one statement.
pub(super) struct Past {
    limit: HeavyHour,
    /// One hour after the other. The last one is the hour that is judged.
    hours: Vec<WorkedHour>,
    /// How much an hour had at least, also of the weeks before the first of these hours.
    amounts: BTreeMap<UtcHour, f64>,
}

/// The number of the statement in one hour, and the one of all statements.
pub(super) struct WorkedHour {
    hour: UtcHour,
    own: Reading,
    whole: Reading,
    was_large: bool,
    in_incident: bool,
}

impl WorkedHour {
    /// Of a number whose hours are only judged once they are over.
    pub fn new(hour: UtcHour, own: Reading, whole: Reading) -> Self {
        Self { hour, own, whole, was_large: false, in_incident: false }
    }
}

impl Past {
    /// `own` is the number of the statement, and `whole` is what it's a part of.
    pub fn of(limit: HeavyHour, ledger: &Ledger, own: &LedgerKey, whole: &LedgerKey) -> Self {
        let read = ledger.hours_with_older(own).zip(ledger.hours_with_older(whole));
        let hours = read.map(|((hour, amount), (_, whole))| {
            let was_large = ledger.was_large_in(own, hour);
            WorkedHour { was_large, ..WorkedHour::new(hour, amount, whole) }
        });
        let older = ledger.older.amounts.get(own).into_iter().flatten().copied();
        let past = Self::of_hours(limit, hours.collect(), older);
        if opens_incidents(own.measure) { past.with_its_incidents() } else { past }
    }

    /// `older` has the statement's number in hours before the first of these.
    pub fn of_hours(limit: HeavyHour, hours: Vec<WorkedHour>, older: impl IntoIterator<Item = (UtcHour, f64)>) -> Self {
        let proven = hours.iter().filter_map(|worked| Some((worked.hour, worked.own.proven()?)));
        let amounts = older.into_iter().chain(proven).filter(|(_, amount)| *amount > 0.0).collect();
        Self { limit, hours, amounts }
    }

    /// From the hour that opened an incident to the last one with that much of the work. The quiet hours that end it are
    /// normal again.
    pub fn with_its_incidents(mut self) -> Self {
        let mut open: Option<(usize, QuietHours)> = None;
        for index in 0..self.hours.len().saturating_sub(1) {
            let WorkedHour { hour, own, whole, was_large, .. } = self.hours[index];
            let weight = self.limit.weigh_closed(own, whole, was_large);
            match (&mut open, &weight) {
                (Some((last, quiet)), _) => {
                    if quiet.enough(self.limit, hour, &weight).is_some() {
                        open = None;
                    } else if matches!(weight, Weight::Heavy(_)) {
                        self.hours[*last + 1..=index].iter_mut().for_each(|hour| hour.in_incident = true);
                        *last = index;
                    }
                }
                (None, Weight::Heavy(_)) if self.opens(index) => {
                    self.hours[index].in_incident = true;
                    open = Some((index, QuietHours::default()));
                }
                (None, _) => {}
            }
        }
        self
    }

    fn opens(&self, index: usize) -> bool {
        let is_unusual = |earlier: EarlierHours| earlier.compared == HourCompared::Unusual;
        self.compare(index, |_| false).is_some_and(is_unusual) && self.earlier_than(index).is_some_and(is_unusual)
    }

    /// What the hours before say about the hour that is judged. `None` if nobody read it.
    pub fn earlier(&self) -> Option<EarlierHours> {
        self.earlier_than(self.hours.len().checked_sub(1)?)
    }

    /// A job that somebody planned is far above the other hours, although nobody has to look at it. Only its schedule
    /// tells it from a problem that comes back.
    fn earlier_than(&self, index: usize) -> Option<EarlierHours> {
        let hour = self.hours[index].hour;
        let earlier = self.compare(index, |_| false)?;
        let like_it = self.like(index);
        let start = run_since(&like_it, hour);
        if let Some(yesterday) = started_the_day_before(&like_it, start) {
            // Without its other runs, it's far above what the statement needs the rest of the day.
            let is_run = |other| other >= start || yesterday.contains(&other);
            let others = self.compare(index, is_run)?;
            if others.compared == HourCompared::Unusual {
                return Some(EarlierHours { compared: HourCompared::Daily, last: yesterday.start.start(), ..others });
            }
        }
        if earlier.compared != HourCompared::Unusual {
            return Some(earlier);
        }
        let planned = like_it.iter().rev().find(|&&other| is_same_schedule(other, hour));
        let compared = if planned.is_some() { HourCompared::Scheduled } else { HourCompared::Unusual };
        let last = planned.or_else(|| like_it.range(..start).next_back()).and_then(|last| last.start());
        Some(EarlierHours { compared, last, ..earlier })
    }

    fn compare(&self, index: usize, is_run: impl Fn(UtcHour) -> bool) -> Option<EarlierHours> {
        let wanted = usize::from(self.limit.compared_hours);
        let before = &self.hours[index.saturating_sub(wanted)..index];
        let in_incident = before.iter().filter(|other| other.in_incident).count();
        let normal: Vec<_> = before.iter().filter(|other| !other.in_incident && !is_run(other.hour)).collect();
        // Nobody knows anything about the hours before the first one.
        let missing = std::iter::repeat_n(Reading::NotRead(NotRead::NoPage), wanted - before.len());
        let readings = normal.iter().map(|other| other.own).chain(missing);
        let was_there = normal.len() < before.len();
        let earlier = self.limit.growth.compare(self.hours[index].own, readings, was_there)?;
        Some(EarlierHours { in_incident: in_incident as u16, ..earlier })
    }

    /// The hours before with about as much.
    fn like(&self, index: usize) -> BTreeSet<UtcHour> {
        let WorkedHour { hour, own, .. } = &self.hours[index];
        let now = own.proven().unwrap_or(0.0);
        let before = self.amounts.range(..hour);
        before.filter(|(_, amount)| self.limit.growth.is_like(now, **amount)).map(|(&hour, _)| hour).collect()
    }
}

fn opens_incidents(measure: LedgerMeasure) -> bool {
    match measure {
        LedgerMeasure::Work(work) => incident_measures().any(|one| one == work),
        LedgerMeasure::Failures => true,
        LedgerMeasure::LongestRun
        | LedgerMeasure::WaitingAtOnce
        | LedgerMeasure::Used
        | LedgerMeasure::SecondsRead
        | LedgerMeasure::SecondsNearLimit
        | LedgerMeasure::SecondsAtLimit
        | LedgerMeasure::ActiveEstimate
        | LedgerMeasure::ActiveSamples => false,
    }
}
