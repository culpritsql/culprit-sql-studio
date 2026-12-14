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
    bounds: ObservationBounds,
    interruption: Option<HistoryBoundary>,
}

impl HistoryWindow {
    pub fn snapshot<D>(
        index: usize,
        header: &StateSnapshotDescription<D>,
        interruption: Option<HistoryBoundary>,
    ) -> Result<Self> {
        let bounds = header.observation_bounds().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        Ok(Self { index, bounds, interruption })
    }

    pub(crate) fn begins_after(&self, end: DateTime<Utc>) -> bool {
        self.bounds.start() > end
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
    /// A replayed pair has the same clock requirements as the two windows selected by the journal.
    pub fn continuous(earlier: ObservationBounds, later: ObservationBounds) -> bool {
        Self::boundary(earlier, later.start()).is_none()
    }

    fn boundary(earlier: ObservationBounds, start: DateTime<Utc>) -> Option<HistoryBoundary> {
        if earlier.end() >= start {
            Some(HistoryBoundary::AmbiguousClock)
        } else if (start - earlier.end()).to_std().is_ok_and(|gap| gap > MAX_COUNTER_HISTORY_SPAN) {
            Some(HistoryBoundary::OutsideWindow)
        } else {
            None
        }
    }

    pub fn before(start: &str, mut windows: Vec<HistoryWindow>, limit: u32) -> Result<Self> {
        let mut cursor = parse_utc_instant(start)?;
        windows.sort_unstable_by_key(|window| window.bounds.end());
        let mut history = Self::default();
        while history.preceding.len() < limit as usize {
            let Some(window) = windows.pop() else { break };
            history.boundary = Self::boundary(window.bounds, cursor)
                .or_else(|| {
                    windows
                        .last()
                        .is_some_and(|older| older.bounds.end() >= window.bounds.start())
                        .then_some(HistoryBoundary::AmbiguousClock)
                })
                .or(window.interruption);
            if history.boundary.is_some() {
                break;
            }
            history.preceding.push(window.index);
            cursor = window.bounds.start();
        }
        Ok(history)
    }
}

/// Original inputs for one reported movement. A supporting reset clock belongs to the later capture.
/// Only a baseline identifies a third capture that the history reader must reopen.
#[derive(Clone, Copy)]
pub struct CounterEvidence<'a> {
    pub before: &'a DiagnosticEvidenceRef,
    pub after: &'a DiagnosticEvidenceRef,
    support: CounterSupport<'a>,
}

#[derive(Clone, Copy)]
enum CounterSupport<'a> {
    Pair,
    Baseline(&'a DiagnosticEvidenceRef),
    ResetClock(&'a DiagnosticEvidenceRef),
}

impl<'a> CounterEvidence<'a> {
    pub fn pair(before: &'a DiagnosticEvidenceRef, after: &'a DiagnosticEvidenceRef) -> Self {
        Self { before, after, support: CounterSupport::Pair }
    }

    pub fn regression(
        start: &'a DiagnosticEvidenceRef,
        middle: &'a DiagnosticEvidenceRef,
        end: &'a DiagnosticEvidenceRef,
    ) -> Self {
        Self { before: middle, after: end, support: CounterSupport::Baseline(start) }
    }

    pub fn with_reset_clock(
        before: &'a DiagnosticEvidenceRef,
        after: &'a DiagnosticEvidenceRef,
        clock: &'a DiagnosticEvidenceRef,
    ) -> Self {
        Self { before, after, support: CounterSupport::ResetClock(clock) }
    }

    pub fn baseline(self) -> Option<&'a DiagnosticEvidenceRef> {
        match self.support {
            CounterSupport::Baseline(start) => Some(start),
            CounterSupport::Pair | CounterSupport::ResetClock(_) => None,
        }
    }

    pub fn prerequisites(self) -> impl Iterator<Item = &'a DiagnosticEvidenceRef> {
        let support = match self.support {
            CounterSupport::Pair => None,
            CounterSupport::Baseline(row) | CounterSupport::ResetClock(row) => Some(row),
        };
        std::iter::once(self.before).chain(support)
    }
}

pub struct CounterEndpoint<'a> {
    pub reference: &'a DiagnosticEvidenceRef,
    pub at: &'a str,
    pub value: Counter,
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
        self.value.get().checked_sub(earlier.value.get()).filter(|delta| *delta > 0)
    }
}
