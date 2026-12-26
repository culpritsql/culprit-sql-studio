//! For which time the source has intervals. It may have none, because it didn't record or because nothing ran. The rest of
//! the hours goes on as usual, so somebody has to say that one is missing.
use super::{missed::Reach, parse_time};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::Result;
use culprit_protocol::{FleetGapReason, TelemetryRange, collector_fleet::IntervalDiscoveryPage};
use serde::{Deserialize, Serialize};

/// The source is asked every few minutes. If it had recorded in between, the asking itself would be in an interval.
const NEXT_LOOK: TimeDelta = TimeDelta::minutes(30);

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Recorded {
    /// Intervals without a hole between them are one span. The oldest comes first.
    spans: Vec<Span>,
    /// When the source said each time that it doesn't record.
    stopped: Vec<Span>,
    /// Whether it said so the last time.
    has_stopped: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
struct Span {
    from: DateTime<Utc>,
    until: DateTime<Utc>,
}

impl Recorded {
    /// The first page of a list, which has the time at which the source was asked.
    pub(super) fn looks(&mut self, page: &IntervalDiscoveryPage) -> Result<()> {
        let at = parse_time(&page.observed_at)?;
        let stops = page.records == Some(false);
        match self.stopped.last_mut().filter(|last| self.has_stopped && at - last.until <= NEXT_LOOK) {
            Some(last) if stops => last.until = last.until.max(at),
            _ if stops => self.stopped.push(Span { from: at, until: at }),
            _ => {}
        }
        self.has_stopped = stops;
        Ok(())
    }

    pub(super) fn add(&mut self, page: &IntervalDiscoveryPage) -> Result<()> {
        for interval in &page.intervals {
            self.spans.push(Span { from: parse_time(&interval.from)?, until: parse_time(&interval.until)? });
        }
        self.join();
        Ok(())
    }

    /// What was before this time has a gap of its own.
    pub(super) fn begins(&mut self, at: DateTime<Utc>) {
        self.spans.retain(|span| span.until > at);
        self.spans.push(Span { from: at, until: at });
        self.join();
    }

    fn join(&mut self) {
        self.spans.sort_by_key(|span| span.from);
        self.spans.dedup_by(|next, span| {
            let joins = next.from <= span.until;
            if joins {
                span.until = span.until.max(next.until);
            }
            joins
        });
    }

    /// The first time between two intervals in which nobody will find another one. Each is named once.
    pub(super) fn take_hole(&mut self, reach: &Reach) -> Option<(TelemetryRange, FleetGapReason)> {
        let mut pairs = self.spans.windows(2);
        let Some(before) = pairs.position(|pair| reach.has_looked_at(pair[0].until, pair[1].from)) else {
            if let ([span], false) = (self.spans.as_slice(), self.has_stopped) {
                self.stopped.retain(|stopped| stopped.until > span.until);
            }
            return None;
        };
        let next = self.spans.remove(before + 1);
        let hole = Span { from: std::mem::replace(&mut self.spans[before].until, next.until), until: next.from };
        let range = TelemetryRange::TimeWindow { from: hole.from.to_rfc3339(), until: hole.until.to_rfc3339() };
        Some((range, self.reason(hole)))
    }

    fn reason(&self, hole: Span) -> FleetGapReason {
        let says_so = |stopped: &Span| {
            let overlaps = stopped.from < hole.until && stopped.until >= hole.from;
            overlaps && stopped.from - hole.from <= NEXT_LOOK && hole.until - stopped.until <= NEXT_LOOK
        };
        if self.stopped.iter().any(says_so) { FleetGapReason::NotRecorded } else { FleetGapReason::NoInterval }
    }
}

#[cfg(test)]
mod tests;
