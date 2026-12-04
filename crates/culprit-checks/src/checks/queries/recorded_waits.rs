//! A native lock total is an observation, not a causal assignment to the statement's slow calls.
use culprit_core::SnapshotDraft as Snapshot;
use culprit_model::{WorkloadKind, waits::WaitClass, workload::QueryStat};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum LockTotal {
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
pub(super) enum WaitSource {
    QueryStore,
    Engine,
}
impl WaitSource {
    pub(super) fn of(snapshot: &Snapshot) -> Self {
        Self::from_workload(snapshot.workload.as_ref().and_then(|workload| workload.kind()))
    }

    fn from_workload(kind: Option<WorkloadKind>) -> Self {
        match kind {
            Some(WorkloadKind::QueryStore) => Self::QueryStore,
            _ => Self::Engine,
        }
    }

    pub fn label(self, server_name: &str) -> String {
        match self {
            Self::QueryStore => culprit_core::t!("provider.mssql.source.query_store"),
            Self::Engine => server_name.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct RecordedLocks {
    pub source: WaitSource,
    pub total: LockTotal,
}
impl RecordedLocks {
    pub fn read(snapshot: &Snapshot, query: &culprit_core::QueryStat) -> Option<Self> {
        let kind = snapshot.workload.as_ref().and_then(|workload| workload.kind());
        Self::from_query(query, kind)
    }

    pub(super) fn from_query<P, C, V, W: culprit_model::waits::RecordedWait, T>(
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

#[cfg(test)]
mod tests;
