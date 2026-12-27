//! Intervals that closed while the collector couldn't read them, because it was down or its database was. The current
//! window always comes first. These follow, oldest first, because the database deletes its oldest history first.
use super::parse_time;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::Result;
use culprit_protocol::TelemetryRange;
use serde::{Deserialize, Serialize};

/// Each late hour may use the database for up to twelve minutes, so a full day keeps it busy for less than five hours
/// beside its current reads. A week would take a day and a half, and by then the next hours could be late too.
pub(super) const LONGEST_CATCH_UP: TimeDelta = TimeDelta::hours(24);

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reach {
    /// Every interval that closed until then was read, or belongs to `missed`.
    covered: Option<DateTime<Utc>>,
    missed: Option<Missed>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Missed {
    /// Behind the last interval that was read.
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    /// The current window has nothing left to read.
    due: bool,
}

impl Reach {
    /// The current window begins at `begins` now. What closed between the last read and then was missed. Returns the
    /// part of it that nobody reads any more, because it closed before `oldest`.
    pub(super) fn extend(&mut self, begins: DateTime<Utc>, oldest: DateTime<Utc>) -> Option<TelemetryRange> {
        let covered = *self.covered.get_or_insert(begins);
        if covered < begins {
            let from = self.missed.as_ref().map_or(covered, |missed| missed.from);
            self.missed = Some(Missed { from, until: begins, due: false });
            self.covered = Some(begins);
        }
        let missed = self.missed.as_mut()?;
        if missed.from >= oldest {
            return None;
        }
        let from = std::mem::replace(&mut missed.from, oldest.min(missed.until));
        let lost = TelemetryRange::TimeWindow { from: from.to_rfc3339(), until: missed.from.to_rfc3339() };
        self.missed.take_if(|missed| missed.from >= missed.until);
        Some(lost)
    }

    /// The current window was read as it was at this time. Returns whether earlier intervals wait.
    pub(super) fn covers(&mut self, until: DateTime<Utc>) -> bool {
        self.covered = self.covered.max(Some(until));
        match &mut self.missed {
            Some(missed) => {
                missed.due = true;
                true
            }
            None => false,
        }
    }

    /// Whether every interval between these times was found, also the missed ones.
    pub(super) fn has_looked_at(&self, from: DateTime<Utc>, until: DateTime<Utc>) -> bool {
        self.covered.is_some_and(|covered| until <= covered)
            && self.missed.as_ref().is_none_or(|missed| until <= missed.from || missed.until <= from)
    }

    /// The missed intervals, if it's their turn.
    pub(super) fn take_due(&mut self) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
        let missed = self.missed.as_mut().filter(|missed| missed.due)?;
        missed.due = false;
        Some((missed.from, missed.until))
    }

    pub(super) fn caught_up(&mut self, interval_end: &str) -> Result<()> {
        let end = parse_time(interval_end)?;
        if let Some(missed) = &mut self.missed {
            missed.from = missed.from.max(end);
        }
        self.missed.take_if(|missed| missed.from >= missed.until);
        Ok(())
    }

    pub(super) fn has_caught_up(&mut self) {
        self.missed = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(hours: i64) -> DateTime<Utc> {
        parse_time("2026-12-01T00:00:00Z").unwrap() + TimeDelta::hours(hours)
    }

    /// The collector looks at two hours, and goes back one day.
    fn look(reach: &mut Reach, now: i64) -> Option<TelemetryRange> {
        reach.extend(at(now - 2), at(now) - LONGEST_CATCH_UP)
    }

    #[test]
    fn what_closed_since_the_last_read_waits_for_the_current_window_and_a_new_outage_adds_to_it() {
        let mut reach = Reach::default();
        assert_eq!(look(&mut reach, 10), None);
        assert!(!reach.covers(at(10)), "what closed before the first start was not missed");
        assert_eq!(look(&mut reach, 11), None);
        assert!(!reach.covers(at(11)));

        assert_eq!(look(&mut reach, 20), None);
        assert_eq!(reach.take_due(), None, "the current window comes first");
        assert!(reach.covers(at(20)));
        assert_eq!(reach.take_due(), Some((at(11), at(18))));
        assert_eq!(reach.take_due(), None);
        reach.caught_up(&at(13).to_rfc3339()).unwrap();

        // Down again before the rest was read.
        assert_eq!(look(&mut reach, 26), None);
        assert!(reach.covers(at(26)));
        assert_eq!(reach.take_due(), Some((at(13), at(24))));
        reach.has_caught_up();
        assert!(!reach.covers(at(27)));
    }

    #[test]
    fn what_is_older_than_a_day_is_given_up_once_and_named() {
        let mut reach = Reach::default();
        look(&mut reach, 10);
        reach.covers(at(10));
        let lost = |from, until| {
            let (from, until) = (at(from).to_rfc3339(), at(until).to_rfc3339());
            Some(TelemetryRange::TimeWindow { from, until })
        };
        assert_eq!(look(&mut reach, 40), lost(10, 16));
        assert_eq!(look(&mut reach, 40), None);
        assert_eq!(look(&mut reach, 41), lost(16, 17));
        assert!(reach.covers(at(41)));
        assert_eq!(reach.take_due(), Some((at(17), at(39))));
        // Down for longer than a day, so nothing of the old range is left, and only a part of the new one.
        assert_eq!(look(&mut reach, 100), lost(17, 76));
    }
}
