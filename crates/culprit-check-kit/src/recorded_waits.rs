//! A native lock total is an observation, not a causal assignment to the statement's slow calls.
use culprit_model::{WorkloadKind, waits::WaitClass, workload::QueryStat};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LockTotal {
    Measured(f64),
    Observed(f64),
}
impl LockTotal {
    pub fn milliseconds(self) -> f64 {
        match self {
            Self::Measured(ms) | Self::Observed(ms) => ms,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitSource {
    QueryStore,
    Engine,
}
impl WaitSource {
    pub fn from_workload(kind: Option<WorkloadKind>) -> Self {
        match kind {
            Some(WorkloadKind::QueryStore) => Self::QueryStore,
            _ => Self::Engine,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RecordedLocks {
    pub source: WaitSource,
    pub total: LockTotal,
}
impl RecordedLocks {
    pub fn from_query<P, C, V, W: culprit_model::waits::RecordedWait, T>(
        query: &QueryStat<P, C, V, W, T>,
        kind: Option<WorkloadKind>,
    ) -> Option<Self> {
        let total = if let Some(ms) = query.measured_wait_ms(WaitClass::Lock) {
            LockTotal::Measured(ms)
        } else {
            LockTotal::Observed(query.observed_wait_ms(WaitClass::Lock).filter(|ms| *ms > 0.0)?)
        };
        Some(Self { source: WaitSource::from_workload(kind), total })
    }
}
