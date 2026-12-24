//! Intervals whose captures fail. After a few tries each one makes way for the others and gets another try later, until
//! the collector no longer goes back that far. So none of them is forgotten, and none holds back a newer one.
use super::parse_time;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::{Result, TelemetryInterval};
use serde::{Deserialize, Serialize};

/// So often an interval is tried before the others go on without it.
const TRIES: u32 = 3;
/// A database that was gone for a moment answers soon. An interval that never succeeds costs one read an hour.
const SHORTEST_PAUSE: TimeDelta = TimeDelta::minutes(5);
const LONGEST_PAUSE: TimeDelta = TimeDelta::hours(1);
/// More than a day of intervals of ten minutes. The saved progress has a limit of its own.
const MAX_INTERVALS: usize = 256;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Failing {
    intervals: Vec<Failure>,
    /// The current window was read since an interval behind it was tried last.
    due: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Failure {
    interval: TelemetryInterval,
    tries: u32,
    /// When it's tried again. Absent while the others still wait for it.
    again_at: Option<DateTime<Utc>>,
}

impl Failing {
    /// Returns whether the others go on without this interval.
    pub(super) fn failed(&mut self, interval: &TelemetryInterval, now: DateTime<Utc>) -> bool {
        let known = self.intervals.iter().position(|failure| failure.interval == *interval);
        let index = known.unwrap_or_else(|| {
            self.intervals.push(Failure { interval: interval.clone(), tries: 0, again_at: None });
            self.intervals.len() - 1
        });
        let failure = &mut self.intervals[index];
        failure.tries = failure.tries.saturating_add(1);
        let Some(pauses) = failure.tries.checked_sub(TRIES) else { return false };
        failure.again_at = Some(now + (SHORTEST_PAUSE * (1 << pauses.min(4))).min(LONGEST_PAUSE));
        true
    }

    pub(super) fn was_read(&mut self, interval: &TelemetryInterval) {
        self.intervals.retain(|failure| failure.interval != *interval);
    }

    pub(super) fn is_set_aside(&self, interval: &TelemetryInterval) -> bool {
        self.again_at(interval).is_some()
    }

    /// Whether it's too early for another try.
    pub(super) fn waits(&self, interval: &TelemetryInterval, now: DateTime<Utc>) -> bool {
        self.again_at(interval).is_some_and(|again_at| now < again_at)
    }

    fn again_at(&self, interval: &TelemetryInterval) -> Option<DateTime<Utc>> {
        self.intervals.iter().find(|failure| failure.interval == *interval)?.again_at
    }

    /// The current window has nothing left to read, so one interval behind it may have a turn.
    pub(super) fn may_go_on(&mut self) {
        self.due = true;
    }

    /// The bounds of the interval that waited longest, if one that closed before the current window may be tried again.
    pub(super) fn take_due(
        &mut self,
        now: DateTime<Utc>,
        begins: DateTime<Utc>,
    ) -> Result<Option<(DateTime<Utc>, DateTime<Utc>)>> {
        if !self.due {
            return Ok(None);
        }
        let mut next: Option<(DateTime<Utc>, &TelemetryInterval)> = None;
        for failure in &self.intervals {
            let Some(again_at) = failure.again_at.filter(|again_at| *again_at <= now) else { continue };
            if parse_time(&failure.interval.until)? <= begins && next.is_none_or(|(earliest, _)| again_at < earliest) {
                next = Some((again_at, &failure.interval));
            }
        }
        let Some((_, interval)) = next else { return Ok(None) };
        let bounds = (parse_time(&interval.from)?, parse_time(&interval.until)?);
        self.due = false;
        Ok(Some(bounds))
    }

    /// The source no longer has the interval with these bounds.
    pub(super) fn has_vanished(
        &mut self,
        (from, until): (DateTime<Utc>, DateTime<Utc>),
    ) -> Result<Option<TelemetryInterval>> {
        for (index, Failure { interval, .. }) in self.intervals.iter().enumerate() {
            if parse_time(&interval.from)? == from && parse_time(&interval.until)? == until {
                return Ok(Some(self.intervals.remove(index).interval));
            }
        }
        Ok(None)
    }

    /// Drops what closed by `oldest`. Returns the first interval that nobody tries any more, so ask until there is none.
    pub(super) fn give_up(&mut self, oldest: DateTime<Utc>) -> Result<Option<TelemetryInterval>> {
        while let Some((index, until)) = self.oldest()? {
            if until > oldest && self.intervals.len() <= MAX_INTERVALS {
                break;
            }
            let failure = self.intervals.remove(index);
            // Another scan still owes the first tries of one that isn't set aside.
            if failure.again_at.is_some() {
                return Ok(Some(failure.interval));
            }
        }
        Ok(None)
    }

    fn oldest(&self) -> Result<Option<(usize, DateTime<Utc>)>> {
        let ends = self.intervals.iter().map(|failure| parse_time(&failure.interval.until));
        let ends = ends.collect::<Result<Vec<_>>>()?;
        Ok(ends.into_iter().enumerate().min_by_key(|(_, until)| *until))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(time: &str) -> DateTime<Utc> {
        parse_time(&format!("2026-12-01T{time}Z")).unwrap()
    }

    fn hour(hour: u32) -> TelemetryInterval {
        TelemetryInterval {
            native_id: hour.to_string(),
            from: at(&format!("{hour:02}:00:00")).to_rfc3339(),
            until: at(&format!("{:02}:00:00", hour + 1)).to_rfc3339(),
        }
    }

    fn set_aside(hours: &[u32], now: DateTime<Utc>) -> Failing {
        let mut failing = Failing::default();
        for number in hours {
            assert!((0..TRIES).map(|_| failing.failed(&hour(*number), now)).eq([false, false, true]));
        }
        failing
    }

    #[test]
    fn an_interval_makes_way_after_three_tries_and_each_later_one_waits_longer() {
        let mut failing = set_aside(&[9], at("10:10:00"));
        for (again, tried) in ["10:15:00", "10:25:00", "10:45:00", "11:25:00", "12:25:00", "13:25:00"]
            .windows(2)
            .map(|pair| (at(pair[0]), at(pair[1])))
            .take(5)
        {
            assert!(failing.waits(&hour(9), again - TimeDelta::seconds(1)), "{again}");
            assert!(!failing.waits(&hour(9), again) && failing.is_set_aside(&hour(9)));
            assert!(failing.failed(&hour(9), again), "one more failure is enough");
            assert!(!failing.waits(&hour(9), tried) && failing.waits(&hour(9), tried - TimeDelta::seconds(1)));
        }
        assert!(!failing.is_set_aside(&hour(10)));
        failing.was_read(&hour(9));
        assert!(!failing.is_set_aside(&hour(9)));
        assert!(!failing.failed(&hour(9), at("14:00:00")), "it starts over");
    }

    #[test]
    fn an_interval_behind_the_window_has_one_turn_each_time_that_the_window_was_read() {
        let mut failing = set_aside(&[8, 7, 11], at("10:10:00"));
        failing.failed(&hour(7), at("10:15:00"));
        let mut due = |failing: &mut Failing, now| failing.take_due(at(now), at("10:00:00")).unwrap();
        assert_eq!(due(&mut failing, "12:00:00"), None, "the window comes first");
        failing.may_go_on();
        assert_eq!(due(&mut failing, "10:14:59"), None);
        assert_eq!(due(&mut failing, "12:00:00"), Some((at("08:00:00"), at("09:00:00"))));
        assert_eq!(due(&mut failing, "12:00:00"), None);
        failing.may_go_on();
        failing.failed(&hour(8), at("12:00:00"));
        assert_eq!(due(&mut failing, "12:00:00"), Some((at("07:00:00"), at("08:00:00"))));
        failing.was_read(&hour(7));
        failing.was_read(&hour(8));
        failing.may_go_on();
        assert_eq!(due(&mut failing, "23:00:00"), None, "the window itself reads what it has");
    }

    #[test]
    fn what_nobody_tries_any_more_is_named_once_and_what_is_still_in_turn_is_not() {
        let mut failing = set_aside(&[9, 7, 12], at("13:00:00"));
        failing.failed(&hour(8), at("13:00:00"));
        assert_eq!(failing.give_up(at("07:59:59")).unwrap(), None);
        assert_eq!(failing.give_up(at("10:00:00")).unwrap(), Some(hour(7)));
        assert_eq!(failing.give_up(at("10:00:00")).unwrap(), Some(hour(9)), "8 was tried once and isn't given up");
        assert_eq!(failing.give_up(at("10:00:00")).unwrap(), None);
        assert_eq!(failing.intervals.len(), 1);
        assert_eq!(failing.has_vanished((at("11:00:00"), at("13:00:00"))).unwrap(), None);
        assert_eq!(failing.has_vanished((at("12:00:00"), at("13:00:00"))).unwrap(), Some(hour(12)));
        assert!(failing.intervals.is_empty());
    }

    #[test]
    fn the_list_has_a_limit_and_the_oldest_leave_it_first() {
        let begins = at("00:00:00");
        let minute = |index: i64| TelemetryInterval {
            native_id: index.to_string(),
            from: (begins + TimeDelta::minutes(index)).to_rfc3339(),
            until: (begins + TimeDelta::minutes(index + 1)).to_rfc3339(),
        };
        let mut failing = Failing::default();
        for index in 0..=MAX_INTERVALS as i64 {
            (0..TRIES).for_each(|_| _ = failing.failed(&minute(index), at("12:00:00")));
        }
        assert_eq!(failing.give_up(begins).unwrap(), Some(minute(0)));
        assert_eq!(failing.give_up(begins).unwrap(), None);
        assert!(serde_json::to_vec(&failing).unwrap().len() < 64 * 1024);
    }
}
