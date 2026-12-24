//! Current queue gauges require native request-level database attribution.
use culprit_model::Counter;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum QueueKind {
    MemoryGrants,
    WorkerTasks,
    /// Requests delayed by compiler admission; these are waiters, not execution-grant or compiler-memory owners.
    CompilationRequests,
}

impl QueueKind {
    pub const fn source_id(self) -> &'static str {
        match self {
            Self::MemoryGrants => crate::read_sources::activity::PENDING_GRANTS.id,
            Self::WorkerTasks => crate::read_sources::activity::WORKER_QUEUE.id,
            Self::CompilationRequests => crate::read_sources::query_store::COMPILATION_QUEUE.id,
        }
    }

    pub const fn observation_key(self) -> &'static str {
        match self {
            Self::MemoryGrants => "memory-grants",
            Self::WorkerTasks => "worker-tasks",
            Self::CompilationRequests => "compilation-requests",
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct QueueSample {
    pub kind: QueueKind,
    /// Native queue members confirmed in `scope`; grants and tasks are different counting units.
    pub count: Counter,
    pub scope: culprit_model::MeasurementScope,
    /// Members of the shared native queue whose request database is unavailable. Coverage metadata only:
    /// these are not this database's measurements and must not be summed across database captures.
    pub unattributed_count: Counter,
    pub longest_wait_ms: Option<Counter>,
    /// Native selection threshold, including when an observed count is zero.
    pub minimum_wait_ms: u32,
}
impl QueueSample {
    /// Only attributed members of the native worker task queue establish pressure.
    pub fn has_waiting_workers(&self, source: &str) -> bool {
        self.kind == QueueKind::WorkerTasks && source == self.kind.source_id() && self.count.get() > 0
    }

    pub fn attribution_complete(&self) -> bool {
        self.unattributed_count.get() == 0
    }
    pub fn is_valid(&self) -> bool {
        self.longest_wait_ms.is_none_or(|wait| self.count.get() > 0 && wait.get() >= u64::from(self.minimum_wait_ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_kind_maps_each_variant_to_its_source_id_and_observation_key() {
        assert_eq!(QueueKind::MemoryGrants.source_id(), crate::read_sources::activity::PENDING_GRANTS.id);
        assert_eq!(QueueKind::WorkerTasks.source_id(), crate::read_sources::activity::WORKER_QUEUE.id);
        assert_eq!(QueueKind::CompilationRequests.source_id(), crate::read_sources::query_store::COMPILATION_QUEUE.id);

        assert_eq!(QueueKind::MemoryGrants.observation_key(), "memory-grants");
        assert_eq!(QueueKind::WorkerTasks.observation_key(), "worker-tasks");
        assert_eq!(QueueKind::CompilationRequests.observation_key(), "compilation-requests");
    }
}
