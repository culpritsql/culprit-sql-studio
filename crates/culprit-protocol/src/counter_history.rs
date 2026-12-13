//! Continuity of native counter readings across distinct captures of the same scoped record.
use crate::{CollectionStop, DiagnosticEvidenceRef, NativeRecordIdentity, StateSnapshotDescription};
use chrono::{DateTime, Utc};
use culprit_model::{Counter, ObservationBounds};
use culprit_model::{Result, locate_error, parse_utc_instant};
use std::time::Duration;

/// Maximum separation of observations admitted to the same counter history.
pub const MAX_COUNTER_HISTORY_SPAN: Duration = Duration::from_secs(60 * 60);

/// A candidate from this series must participate in ordering even if it cannot establish ownership.
pub struct HistoryWindow {
    index: usize,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    interruption: Option<HistoryBoundary>,
}

impl HistoryWindow {
    pub fn snapshot<D>(
        index: usize,
        header: &StateSnapshotDescription<D>,
        interruption: Option<HistoryBoundary>,
    ) -> Result<Self> {
        let from = parse_utc_instant(&header.observed_from)?;
        let until = parse_utc_instant(&header.observed_until)?;
        if until < from {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(Self { index, from, until, interruption })
    }

    pub(crate) fn begins_after(&self, end: DateTime<Utc>) -> bool {
        self.from > end
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum HistoryBoundary {
    AmbiguousClock,
    OutsideWindow,
    ChangedRole,
    UnqualifiedCapture,
}

/// Original roster indices, nearest first. Stop at the first uncertain interval and retain
/// the established prefix. Skipping a nearer missing or overlapping observation would invent continuity.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CounterHistory {
    pub preceding: Vec<usize>,
    pub boundary: Option<HistoryBoundary>,
}

impl CounterHistory {
    pub fn before(start: &str, mut windows: Vec<HistoryWindow>, limit: u32) -> Result<Self> {
        let mut cursor = parse_utc_instant(start)?;
        windows.sort_unstable_by_key(|window| window.until);
        let mut history = Self::default();
        while history.preceding.len() < limit as usize {
            let Some(window) = windows.pop() else { break };
            history.boundary = if window.until >= cursor {
                Some(HistoryBoundary::AmbiguousClock)
            } else if (cursor - window.until).to_std().is_ok_and(|age| age > MAX_COUNTER_HISTORY_SPAN) {
                Some(HistoryBoundary::OutsideWindow)
            } else if windows.last().is_some_and(|older| older.until >= window.from) {
                Some(HistoryBoundary::AmbiguousClock)
            } else {
                window.interruption
            };
            if history.boundary.is_some() {
                break;
            }
            history.preceding.push(window.index);
            cursor = window.from;
        }
        Ok(history)
    }
}

pub struct CounterEndpoint<'a> {
    pub reference: &'a DiagnosticEvidenceRef,
    pub at: &'a str,
    pub value: &'a str,
}

impl CounterEndpoint<'_> {
    pub fn increase_from(&self, earlier: &Self, source_name: &str) -> Option<u64> {
        let bounds = ObservationBounds::new(earlier.at, self.at)?;
        if !bounds.has_positive_duration()
            || !bounds.duration_at_most(MAX_COUNTER_HISTORY_SPAN)
            || earlier.reference.source_scope_id != self.reference.source_scope_id
            || earlier.reference.capture == self.reference.capture
            || earlier.reference.native_key != self.reference.native_key
            || !matches!(&self.reference.native_key, NativeRecordIdentity::Operational { source, .. } if source == source_name)
            || !earlier.reference.is_valid()
            || !self.reference.is_valid()
        {
            return None;
        }
        let current = Counter::parse(self.value).ok()?;
        let prior = Counter::parse(earlier.value).ok()?;
        current.get().checked_sub(prior.get()).filter(|delta| *delta > 0)
    }
}
