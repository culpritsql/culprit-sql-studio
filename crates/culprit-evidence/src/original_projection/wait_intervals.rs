//! Adjacent retained wait snapshots. Both observations must identify the same
//! native counter and reset generation; an absent row never stands for zero.
use super::invalid;
use chrono::{DateTime, SecondsFormat, Utc};
use culprit_model::{MeasurementScope, ResetMarker, Result, WaitClass, locate_error, parse_utc_instant};
use culprit_protocol::{
    DiagnosticCaptureRef, WindowNativeClock, WindowWaitDelta, WindowWaitInterval,
    wait_semantics::{
        WaitCounterObservation,
        counters::{WaitCounterValues, WaitIncrease},
    },
};
use std::collections::{BTreeMap, HashMap, HashSet};

const MAX_WAIT_DELTAS_PER_INTERVAL: usize = 32;

struct Reading<'a> {
    row: &'a WaitCounterObservation,
    counts: WaitCounterValues,
    class: WaitClass,
}

impl Reading<'_> {
    fn key(&self) -> (&str, &str) {
        (&self.row.source, &self.row.wait_type)
    }

    fn increase_from(&self, before: &Self) -> Option<WaitIncrease> {
        if self.row.scope != before.row.scope
            || self.row.reset == ResetMarker::Unknown
            || self.row.reset != before.row.reset
        {
            return None;
        }
        let increase = self.counts.increase_from(before.counts)?;
        (increase.wait_ms > 0 || increase.waiting_tasks > 0).then_some(increase)
    }

    fn to_display(&self, increase: WaitIncrease) -> WindowWaitDelta {
        WindowWaitDelta {
            category: self.class.category().to_owned(),
            wait_type: Some(self.row.wait_type.clone()),
            wait_ms: increase.wait_ms as f64,
            signal_wait_ms: increase.signal_wait_ms as f64,
            waiting_tasks: increase.waiting_tasks as f64,
            max_wait_ms: Some(self.counts.max_wait_ms),
        }
    }
}

struct Sample<'a> {
    original: DiagnosticCaptureRef,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    read_complete: bool,
    rows: Vec<Reading<'a>>,
}

impl Sample<'_> {
    fn intervals_since(&self, previous: &Self) -> Vec<WindowWaitInterval> {
        if previous.until > self.from || previous.until >= self.until {
            return Vec::new();
        }
        let baseline = previous.rows.iter().map(|row| (row.key(), row)).collect::<HashMap<_, _>>();
        let mut measured = self
            .rows
            .iter()
            .filter_map(|row| {
                let change = row.increase_from(baseline.get(&row.key())?)?;
                Some((row, change))
            })
            .collect::<Vec<_>>();
        // Stable ties retain the current capture's native order. Round only the selected display values.
        measured.sort_by_key(|(_, change)| std::cmp::Reverse(change.wait_ms));
        measured.truncate(MAX_WAIT_DELTAS_PER_INTERVAL);
        let mut intervals: Vec<WindowWaitInterval> = Vec::new();
        for (row, change) in measured {
            let scope = row.row.scope;
            let wait = row.to_display(change);
            if let Some(interval) = intervals.iter_mut().find(|interval| interval.scope == scope) {
                interval.waits.push(wait);
            } else {
                intervals.push(self.interval(previous, scope, wait));
            }
        }
        intervals
    }

    fn interval(&self, previous: &Self, scope: MeasurementScope, first: WindowWaitDelta) -> WindowWaitInterval {
        WindowWaitInterval {
            baseline: previous.original.clone(),
            current: self.original.clone(),
            from: previous.until.to_rfc3339_opts(SecondsFormat::Nanos, true),
            until: self.until.to_rfc3339_opts(SecondsFormat::Nanos, true),
            scope,
            read_complete: previous.read_complete && self.read_complete,
            waits: vec![first],
        }
    }
}

/// Each authenticated source scope owns an independent chronology.
#[derive(Default)]
pub struct WaitIntervals<'a> {
    groups: BTreeMap<String, Vec<Sample<'a>>>,
}

impl<'a> WaitIntervals<'a> {
    pub fn include(
        &mut self,
        original: DiagnosticCaptureRef,
        clock: &WindowNativeClock,
        read_complete: bool,
        rows: impl IntoIterator<Item = (&'a WaitCounterObservation, WaitClass)>,
    ) -> Result<()> {
        let (from, until) = match clock {
            WindowNativeClock::Observation { from, until } | WindowNativeClock::Interval { from, until } => {
                (parse_utc_instant(from)?, parse_utc_instant(until)?)
            }
            WindowNativeClock::Unknown => return Ok(()),
        };
        if !original.is_valid() || from > until {
            return Err(locate_error!(invalid()));
        }
        let mut seen = HashSet::new();
        let mut readings = Vec::new();
        for (row, class) in rows {
            if !seen.insert((&row.source, &row.wait_type)) {
                return Err(locate_error!(invalid()));
            }
            let counts = row.checked_counts().ok_or_else(|| locate_error!(invalid()))?;
            readings.push(Reading { row, counts, class });
        }
        // Even a measured empty sample is a boundary. Do not bridge over a missing counter.
        self.groups.entry(original.source_scope_id.clone()).or_default().push(Sample {
            original,
            from,
            until,
            read_complete,
            rows: readings,
        });
        Ok(())
    }

    pub fn finish(self, check_cancelled: &dyn Fn() -> Result<()>) -> Result<Vec<WindowWaitInterval>> {
        let mut intervals = Vec::new();
        for mut points in self.groups.into_values() {
            check_cancelled()?;
            // The interval clock is the observation end. An equal end cannot
            // select either receipt, and remains a boundary for neighboring pairs.
            let mut endpoints = HashMap::<_, usize>::new();
            for point in &points {
                *endpoints.entry(point.until).or_default() += 1;
            }
            points.sort_by_key(|point| (point.from, point.until));
            for pair in points.windows(2) {
                check_cancelled()?;
                if pair.iter().all(|point| endpoints[&point.until] == 1) {
                    intervals.extend(pair[1].intervals_since(&pair[0]));
                }
            }
        }
        intervals.sort_by(|a, b| (&a.from, &a.until).cmp(&(&b.from, &b.until)));
        Ok(intervals)
    }
}

#[cfg(test)]
mod tests;
