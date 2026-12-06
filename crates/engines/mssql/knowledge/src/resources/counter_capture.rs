//! Shared and database counter captures retain their exact membership, native clock and per-source outcome.
use crate::{
    activity::WaitSample, dataset::MssqlDataset, memory_failures::MssqlOutOfMemoryObservation,
    resources::pool::MssqlPoolCurrentAuthority,
};
use culprit_model::StateSourceCoverage;
use culprit_protocol::{CollectionBudget, NativeReadContext};
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CounterRead {
    Waits,
    MemoryFailures,
}
impl CounterRead {
    pub fn dataset(self) -> MssqlDataset {
        match self {
            Self::Waits => MssqlDataset::WaitCounters,
            Self::MemoryFailures => MssqlDataset::MemoryFailures,
        }
    }
}
pub fn wait_budget(caller: &CollectionBudget) -> CollectionBudget {
    // Includes both clocks, original/final authority, source and owned session setup.
    caller.intersection(&CollectionBudget {
        max_queries: 8,
        max_snapshot_rows: 500,
        page_rows: 500,
        page_bytes: 256 * 1024,
        total_bytes: 1024 * 1024,
        statement_timeout_ms: 1000,
        total_timeout_ms: 15000,
        ..CollectionBudget::upper_limits()
    })
}
pub enum CounterRows {
    Waits(Vec<WaitSample>),
    MemoryFailures(Vec<MssqlOutOfMemoryObservation>),
}
impl CounterRows {
    pub fn count(&self) -> usize {
        match self {
            Self::Waits(rows) => rows.len(),
            Self::MemoryFailures(rows) => rows.len(),
        }
    }
}
pub struct CounterFrame {
    pub context: NativeReadContext,
    pub pool: Option<MssqlPoolCurrentAuthority>,
    pub coverage: StateSourceCoverage,
    pub rows: Option<CounterRows>,
}
