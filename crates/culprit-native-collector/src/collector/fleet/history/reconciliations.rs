//! Revisit recent intervals once after closing to include late counters. This is a
//! scheduling hint only. Suppression still requires an exact durable capture receipt.
use super::parse_time;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::{Result, TelemetryInterval};
use culprit_protocol::{CapturedRange, capture_digest};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const LATE_COUNTER_DELAY: TimeDelta = TimeDelta::minutes(15);
const RETRY_DELAY: TimeDelta = TimeDelta::minutes(5);
const MAX_INTERVALS: usize = 256;

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Reconciliations(BTreeMap<String, Observation>);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    end: DateTime<Utc>,
    retry: Option<DateTime<Utc>>,
}

impl Reconciliations {
    pub(super) fn is_settled(&self, range: &CapturedRange, now: DateTime<Utc>) -> Result<bool> {
        Ok(self.0.get(&capture_digest(range)?).is_some_and(|last| last.retry.is_none_or(|retry| now < retry)))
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
        all_resolved: bool,
    ) -> Result<()> {
        self.0.retain(|_, entry| entry.end >= cutoff);
        let end = parse_time(&interval.until)?;
        if end < cutoff {
            return Ok(());
        }
        let revisit = end + LATE_COUNTER_DELAY;
        let retry = if !all_resolved { Some(observed + RETRY_DELAY) } else { (observed < revisit).then_some(revisit) };
        self.0.insert(capture_digest(range)?, Observation { end, retry });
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

    #[test]
    fn only_a_late_complete_capture_settles_the_interval_for_the_rest_of_the_window() {
        let end = parse_time("2026-12-01T10:00:00Z").unwrap();
        let cutoff = end - TimeDelta::hours(2);
        let interval = TelemetryInterval {
            native_id: "15".into(),
            from: (end - TimeDelta::hours(1)).to_rfc3339(),
            until: end.to_rfc3339(),
        };
        let range = CapturedRange {
            scope_id: culprit_model::plan::digest(b"scope"),
            range: TelemetryRange::NativeInterval { interval: interval.clone() },
        };
        let mut recent = Reconciliations::default();
        assert!(!recent.is_settled(&range, end).unwrap());
        recent.record(&range, &interval, end, cutoff, true).unwrap();
        assert!(recent.is_settled(&range, end + TimeDelta::minutes(14)).unwrap());
        assert!(!recent.is_settled(&range, end + TimeDelta::minutes(15)).unwrap());

        let acquired = end + TimeDelta::minutes(32);
        recent.record(&range, &interval, acquired, cutoff, false).unwrap();
        assert!(recent.is_settled(&range, acquired + TimeDelta::minutes(4)).unwrap());
        assert!(!recent.is_settled(&range, acquired + TimeDelta::minutes(5)).unwrap());

        recent.record(&range, &interval, acquired + RETRY_DELAY, cutoff, true).unwrap();
        assert!(recent.is_settled(&range, end + TimeDelta::hours(1)).unwrap());
    }
}
