//! Portable scan history. The caller supplies admitted observations and owns all storage.
pub mod ages;
pub mod baselines;
pub mod periods;
pub mod replica;
pub mod trends;

use culprit_model::period::epoch;

/// Tolerance in seconds when comparing an estimated start with an independently observed clock.
pub const SAME_TIME: f64 = 120.0;
/// Subject of the events that say usage counters started over.
pub const USAGE: &str = "index usage";
/// Default timeline lookback window in days when no prior scan exists.
pub const HISTORY_DAYS: f64 = 30.0;

pub const HISTORY_SECONDS: f64 = HISTORY_DAYS * 86_400.0;

/// Shared by the scan diff and its stored input references. Equal instants never establish a baseline.
pub fn scan_precedes(previous: &str, current: &str) -> bool {
    culprit_model::time::ObservationBounds::new(previous, current).is_some_and(|bounds| bounds.has_positive_duration())
}

/// A source of counters recorded before the prepared scan, in chronological order.
pub trait HistoryReader {
    fn counters(&self, window: HistoryWindow) -> Vec<trends::Counters>;
}

/// Embedders can prepare an in-memory series without a filesystem or service runtime.
impl HistoryReader for &[trends::Counters] {
    fn counters(&self, window: HistoryWindow) -> Vec<trends::Counters> {
        self.iter().filter(|c| window.includes(&c.taken_at)).cloned().collect()
    }
}

/// Only previously observed evidence contributes to a scan. File timestamps are a coarse prefilter.
#[derive(Clone, Copy)]
pub struct HistoryWindow {
    since: f64,
    before: f64,
}

impl HistoryWindow {
    pub fn before(taken_at: &str) -> Option<Self> {
        let before = epoch(taken_at)?;
        Some(Self { since: before - HISTORY_SECONDS, before })
    }

    pub fn includes_file(self, timestamp: f64) -> bool {
        timestamp >= self.since - 1.0 && timestamp < self.before
    }

    pub fn includes(self, taken_at: &str) -> bool {
        epoch(taken_at).is_some_and(|at| (self.since..self.before).contains(&at))
    }
}

#[cfg(test)]
mod tests;
