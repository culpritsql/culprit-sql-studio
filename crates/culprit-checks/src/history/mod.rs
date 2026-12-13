//! Portable scan history. The caller supplies admitted observations and owns all storage.
pub mod ages;
pub mod baselines;
pub mod periods;
pub mod replica;
pub mod trends;

use crate::views::history_diff::HISTORY_DAYS;
use culprit_model::period::epoch;

pub const HISTORY_SECONDS: f64 = HISTORY_DAYS * 86_400.0;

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
