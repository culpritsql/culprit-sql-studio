//! Revisit recent intervals once after closing to include late counters. This is a
//! scheduling hint only. Suppression still requires an exact durable capture receipt.
use super::{parse_time, slow::SlowBodies};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::{Result, TelemetryInterval};
use culprit_protocol::{CapturedRange, capture_digest};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const LATE_COUNTER_DELAY: TimeDelta = TimeDelta::minutes(15);
/// The counters are read each time, so what is missing never brings an interval back sooner.
pub(super) const RETRY_DELAY: TimeDelta = TimeDelta::minutes(5);
const MAX_INTERVALS: usize = 256;

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Reconciliations(BTreeMap<String, Observation>);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    end: DateTime<Utc>,
    retry: Option<DateTime<Utc>>,
    /// Bodies are missing, and the server is too slow to be asked for them.
    waits_for_server: bool,
}

/// When an interval is read again for its missing bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Again {
    /// Nothing is missing.
    Never,
    In(TimeDelta),
    WhenTheServerAnswers,
}

impl Reconciliations {
    pub(super) fn is_settled(&self, range: &CapturedRange, now: DateTime<Utc>, slow: &SlowBodies) -> Result<bool> {
        Ok(self.0.get(&capture_digest(range)?).is_some_and(|last| {
            last.retry.is_none_or(|retry| now < retry) && !(last.waits_for_server && slow.wakes_waiting(now))
        }))
    }

    /// Whether the interval's costliest queries were published since it closed.
    pub(super) fn knows(&self, range: &CapturedRange) -> Result<bool> {
        Ok(self.0.contains_key(&capture_digest(range)?))
    }

    pub(super) fn record(
        &mut self,
        range: &CapturedRange,
        interval: &TelemetryInterval,
        observed: DateTime<Utc>,
        cutoff: DateTime<Utc>,
        again: Again,
    ) -> Result<()> {
        self.0.retain(|_, entry| entry.end >= cutoff);
        let end = parse_time(&interval.until)?;
        if end < cutoff {
            return Ok(());
        }
        let revisit = end + LATE_COUNTER_DELAY;
        let waits_for_server = again == Again::WhenTheServerAnswers;
        let again = if let Again::In(delay) = again { Some(observed + delay.max(RETRY_DELAY)) } else { None };
        let retry = again.into_iter().chain((observed < revisit).then_some(revisit)).min();
        self.0.insert(capture_digest(range)?, Observation { end, retry, waits_for_server });
        if self.0.len() > MAX_INTERVALS
            && let Some((id, _)) = self.0.iter().min_by_key(|(_, entry)| entry.end)
        {
            self.0.remove(&id.clone());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::TelemetryRange;

    fn nine_to_ten() -> (CapturedRange, TelemetryInterval, DateTime<Utc>) {
        let end = parse_time("2026-12-01T10:00:00Z").unwrap();
        let interval = TelemetryInterval {
            native_id: "15".into(),
            from: (end - TimeDelta::hours(1)).to_rfc3339(),
            until: end.to_rfc3339(),
        };
        let range = CapturedRange {
            scope_id: culprit_model::plan::digest(b"scope"),
            range: TelemetryRange::NativeInterval { interval: interval.clone() },
        };
        (range, interval, end)
    }

    #[test]
    fn only_a_late_complete_capture_settles_the_interval_for_the_rest_of_the_window() {
        let (range, interval, end) = nine_to_ten();
        let cutoff = end - TimeDelta::hours(2);
        let mut recent = Reconciliations::default();
        assert!(!recent.is_settled(&range, end, &SlowBodies::default()).unwrap());
        recent.record(&range, &interval, end, cutoff, Again::Never).unwrap();
        assert!(recent.is_settled(&range, end + TimeDelta::minutes(14), &SlowBodies::default()).unwrap());
        assert!(!recent.is_settled(&range, end + TimeDelta::minutes(15), &SlowBodies::default()).unwrap());

        let acquired = end + TimeDelta::minutes(32);
        recent.record(&range, &interval, acquired, cutoff, Again::In(RETRY_DELAY)).unwrap();
        assert!(recent.is_settled(&range, acquired + TimeDelta::minutes(4), &SlowBodies::default()).unwrap());
        assert!(!recent.is_settled(&range, acquired + TimeDelta::minutes(5), &SlowBodies::default()).unwrap());

        recent.record(&range, &interval, acquired + RETRY_DELAY, cutoff, Again::Never).unwrap();
        assert!(recent.is_settled(&range, end + TimeDelta::hours(1), &SlowBodies::default()).unwrap());
    }

    /// The look after the one that captured the interval so many minutes after it closed.
    fn next_look(captured: i64, again: Again) -> Option<i64> {
        let (range, interval, end) = nine_to_ten();
        let mut recent = Reconciliations::default();
        let observed = end + TimeDelta::minutes(captured);
        recent.record(&range, &interval, observed, end - TimeDelta::hours(2), again).unwrap();
        (captured..600).find(|minute| {
            !recent.is_settled(&range, end + TimeDelta::minutes(*minute), &SlowBodies::default()).unwrap()
        })
    }

    #[test]
    fn an_interval_comes_back_when_a_rest_ends_and_no_later_than_for_its_late_counters() {
        let hour = Again::In(TimeDelta::hours(1));
        assert_eq!(next_look(16, hour), Some(76));
        assert_eq!(next_look(14, hour), Some(15), "late counters don't wait for a slow plan");
        assert_eq!(next_look(15, hour), Some(75));
        assert_eq!(next_look(4, Again::In(RETRY_DELAY)), Some(9));
        assert_eq!(next_look(16, Again::In(TimeDelta::seconds(2))), Some(21), "and it doesn't come back at once");
        assert_eq!(next_look(16, Again::Never), None);
    }

    #[test]
    fn an_interval_that_waits_for_a_slow_server_comes_back_when_the_server_answers() {
        let (range, interval, end) = nine_to_ten();
        let mut recent = Reconciliations::default();
        let captured = end + TimeDelta::minutes(20);
        let cutoff = end - TimeDelta::hours(2);
        let mut slow = SlowBodies::default();
        recent.record(&range, &interval, captured, cutoff, Again::WhenTheServerAnswers).unwrap();
        // It tries by itself after a short rest, and an hour after a long one.
        for minutes in [15, 30, 120] {
            slow.server_is_slow(captured);
            let tries = captured + TimeDelta::minutes(minutes);
            assert!(recent.is_settled(&range, tries - TimeDelta::seconds(1), &slow).unwrap(), "{minutes}");
            assert!(!recent.is_settled(&range, tries, &slow).unwrap(), "{minutes}");
        }
        assert!(!recent.is_settled(&range, captured, &SlowBodies::default()).unwrap(), "a body arrived");
        // One that has everything doesn't come back.
        recent.record(&range, &interval, captured, cutoff, Again::Never).unwrap();
        assert!(recent.is_settled(&range, captured, &SlowBodies::default()).unwrap());
        // Late counters don't wait for the server.
        recent.record(&range, &interval, end, cutoff, Again::WhenTheServerAnswers).unwrap();
        slow.server_is_slow(end);
        assert!(recent.is_settled(&range, end + TimeDelta::minutes(14), &slow).unwrap());
        assert!(!recent.is_settled(&range, end + TimeDelta::minutes(15), &slow).unwrap());
    }
}
