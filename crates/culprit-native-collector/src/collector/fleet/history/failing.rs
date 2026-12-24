//! Intervals whose captures fail. After a few tries each one makes way for the others and gets another try later, until
//! the collector no longer goes back that far. So none of them is forgotten, and none holds back a newer one.
use super::parse_time;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::{Result, TelemetryInterval};
use culprit_protocol::{CapturedRange, TelemetryRange};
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
    /// With it, the archive can say what it has of this interval.
    scope_id: String,
    tries: u32,
    /// When it's tried again. Absent while the others still wait for it.
    again_at: Option<DateTime<Utc>>,
}

impl Failure {
    /// Returns whether the others go on without this interval.
    fn failed(&mut self, now: DateTime<Utc>) -> bool {
        self.tries = self.tries.saturating_add(1);
        let Some(pauses) = self.tries.checked_sub(TRIES) else { return false };
        self.again_at = Some(now + (SHORTEST_PAUSE * (1 << pauses.min(4))).min(LONGEST_PAUSE));
        true
    }

    fn range(&self) -> Result<CapturedRange> {
        let range = TelemetryRange::NativeInterval { interval: self.interval.clone() }.canonical()?;
        Ok(CapturedRange { scope_id: self.scope_id.clone(), range })
    }

    fn is(&self, range: &CapturedRange) -> bool {
        self.range().is_ok_and(|own| own.range == range.range)
    }
}

impl Failing {
    /// Returns whether the others go on without this interval.
    pub(super) fn failed(&mut self, interval: &TelemetryInterval, scope_id: &str, now: DateTime<Utc>) -> bool {
        self.entry(interval, scope_id).failed(now)
    }

    /// The source changed between two reads of this interval. That is no failed try, but it has to be read again.
    pub(super) fn interrupted(&mut self, interval: &TelemetryInterval, scope_id: &str, now: DateTime<Utc>) {
        self.entry(interval, scope_id).again_at.get_or_insert(now);
    }

    fn entry(&mut self, interval: &TelemetryInterval, scope_id: &str) -> &mut Failure {
        let known = self.intervals.iter().position(|failure| failure.interval == *interval);
        let index = known.unwrap_or_else(|| {
            let (interval, scope_id) = (interval.clone(), String::new());
            self.intervals.push(Failure { interval, scope_id, tries: 0, again_at: None });
            self.intervals.len() - 1
        });
        let failure = &mut self.intervals[index];
        failure.scope_id = scope_id.into();
        failure
    }

    /// One more try that led to nothing.
    pub(super) fn put_off(&mut self, range: &CapturedRange, now: DateTime<Utc>) {
        if let Some(failure) = self.intervals.iter_mut().find(|failure| failure.is(range)) {
            failure.failed(now);
        }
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

    /// The interval with these bounds.
    pub(super) fn between(&self, (from, until): (DateTime<Utc>, DateTime<Utc>)) -> Result<Option<CapturedRange>> {
        for failure in &self.intervals {
            if parse_time(&failure.interval.from)? == from && parse_time(&failure.interval.until)? == until {
                return failure.range().map(Some);
            }
        }
        Ok(None)
    }

    /// The oldest interval that nobody tries any more: it closed by `oldest`, or there are too many. Forget it before
    /// asking for the next one.
    pub(super) fn expired(&mut self, oldest: Option<DateTime<Utc>>) -> Result<Option<CapturedRange>> {
        let mut first: Option<(DateTime<Utc>, usize)> = None;
        let mut unfinished = vec![];
        for (index, failure) in self.intervals.iter().enumerate() {
            let until = parse_time(&failure.interval.until)?;
            let is_behind = oldest.is_some_and(|oldest| until <= oldest);
            if failure.again_at.is_none() {
                // Another scan still owes it its first tries.
                unfinished.extend(is_behind.then(|| failure.interval.clone()));
            } else if (is_behind || self.is_over_limit()) && first.is_none_or(|(earliest, _)| until < earliest) {
                first = Some((until, index));
            }
        }
        let first = first.map(|(_, index)| self.intervals[index].range()).transpose()?;
        self.intervals.retain(|failure| !unfinished.contains(&failure.interval));
        Ok(first)
    }

    pub(super) fn is_over_limit(&self) -> bool {
        self.intervals.len() > MAX_INTERVALS
    }

    pub(super) fn forget(&mut self, range: &CapturedRange) {
        self.intervals.retain(|failure| !failure.is(range));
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

    fn range(interval: &TelemetryInterval) -> TelemetryRange {
        TelemetryRange::NativeInterval { interval: interval.clone() }.canonical().unwrap()
    }

    fn set_aside(hours: &[u32], now: DateTime<Utc>) -> Failing {
        let mut failing = Failing::default();
        for number in hours {
            assert!((0..TRIES).map(|_| failing.failed(&hour(*number), "scope", now)).eq([false, false, true]));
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
            assert!(failing.failed(&hour(9), "scope", again), "one more failure is enough");
            assert!(!failing.waits(&hour(9), tried) && failing.waits(&hour(9), tried - TimeDelta::seconds(1)));
        }
        assert!(!failing.is_set_aside(&hour(10)));
        failing.was_read(&hour(9));
        assert!(!failing.is_set_aside(&hour(9)));
        assert!(!failing.failed(&hour(9), "scope", at("14:00:00")), "it starts over");
    }

    #[test]
    fn an_interval_behind_the_window_has_one_turn_each_time_that_the_window_was_read() {
        let mut failing = set_aside(&[8, 7, 11], at("10:10:00"));
        failing.failed(&hour(7), "scope", at("10:15:00"));
        let due = |failing: &mut Failing, now| failing.take_due(at(now), at("10:00:00")).unwrap();
        assert_eq!(due(&mut failing, "12:00:00"), None, "the window comes first");
        failing.may_go_on();
        assert_eq!(due(&mut failing, "10:14:59"), None);
        assert_eq!(due(&mut failing, "12:00:00"), Some((at("08:00:00"), at("09:00:00"))));
        assert_eq!(due(&mut failing, "12:00:00"), None);
        failing.may_go_on();
        failing.failed(&hour(8), "scope", at("12:00:00"));
        assert_eq!(due(&mut failing, "12:00:00"), Some((at("07:00:00"), at("08:00:00"))));
        failing.was_read(&hour(7));
        failing.was_read(&hour(8));
        failing.may_go_on();
        assert_eq!(due(&mut failing, "23:00:00"), None, "the window itself reads what it has");
    }

    #[test]
    fn what_nobody_tries_any_more_is_named_once_and_what_is_still_in_turn_is_not() {
        let mut failing = set_aside(&[9, 7, 12], at("13:00:00"));
        failing.failed(&hour(8), "scope", at("13:00:00"));
        let expired = |failing: &mut Failing, oldest| {
            let expired = failing.expired(Some(at(oldest))).unwrap();
            expired.inspect(|range| failing.forget(range)).map(|expired| expired.range)
        };
        assert_eq!(expired(&mut failing, "07:59:59"), None);
        assert_eq!(expired(&mut failing, "10:00:00"), Some(range(&hour(7))));
        assert_eq!(expired(&mut failing, "10:00:00"), Some(range(&hour(9))), "8 was tried once and isn't given up");
        assert_eq!(expired(&mut failing, "10:00:00"), None);
        assert_eq!(failing.intervals.len(), 1);
        assert!(failing.between((at("11:00:00"), at("13:00:00"))).unwrap().is_none());
        let deleted = failing.between((at("12:00:00"), at("13:00:00"))).unwrap().unwrap();
        assert_eq!((deleted.scope_id.as_str(), &deleted.range), ("scope", &range(&hour(12))));
        // The archive didn't say whether it has this one.
        failing.put_off(&deleted, at("13:30:00"));
        assert!(failing.waits(&hour(12), at("13:39:59")) && !failing.waits(&hour(12), at("13:40:00")));
        failing.forget(&deleted);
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
            (0..TRIES).for_each(|_| _ = failing.failed(&minute(index), &"a".repeat(64), at("12:00:00")));
        }
        let first = failing.expired(None).unwrap().unwrap();
        assert_eq!(first.range, range(&minute(0)));
        failing.forget(&first);
        assert!(failing.expired(None).unwrap().is_none());
        assert!(serde_json::to_vec(&failing).unwrap().len() < 80 * 1024);
    }
}
