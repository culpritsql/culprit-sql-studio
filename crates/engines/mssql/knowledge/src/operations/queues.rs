//! Current queue gauges require native request-level database attribution.
use culprit_check_kit::incident_limit::Extent;
use culprit_model::Counter;
use serde::{Deserialize, Serialize};
use std::time::Duration;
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
    /// Members of the shared native queue whose request database is unavailable. These are not this database's
    /// measurements and must not be summed across database captures. A new connection that waits for a worker is one of
    /// them, because it has no request before it gets one.
    pub unattributed_count: Counter,
    /// How long one of them has waited at most.
    pub unattributed_longest_wait_ms: Option<Counter>,
    pub longest_wait_ms: Option<Counter>,
    /// Native selection threshold, including when an observed count is zero.
    pub minimum_wait_ms: u32,
}
impl QueueSample {
    /// How many tasks wait for a worker of the server that this database runs on, and for how long. `None` if this is
    /// another queue.
    pub fn waiting_for_a_worker(&self, source: &str) -> Option<Extent> {
        let is_known = self.kind == QueueKind::WorkerTasks && source == self.kind.source_id();
        let lasts = self.longest_of_everybody_ms().map(|longest| Duration::from_millis(longest.get()));
        is_known.then(|| Extent { count: Some(self.everybody()), ..Extent::lasting(lasts) })
    }

    /// All members, whether their database is known or not. They wait for the same thing.
    pub(crate) fn everybody(&self) -> u64 {
        self.count.get().saturating_add(self.unattributed_count.get())
    }

    /// `None` if the queue is empty or nobody measured it.
    pub(crate) fn longest_of_everybody_ms(&self) -> Option<Counter> {
        self.longest_wait_ms.max(self.unattributed_longest_wait_ms)
    }

    /// Whether nothing of the queue is missing here. Nobody can say for which database a new connection waits. For a
    /// worker that doesn't matter: all of them wait for the same ones, and the row counts them.
    pub fn is_whole(&self) -> bool {
        self.kind == QueueKind::WorkerTasks || self.attribution_complete()
    }

    pub fn attribution_complete(&self) -> bool {
        self.unattributed_count.get() == 0
    }
    pub fn is_valid(&self) -> bool {
        [(self.count, self.longest_wait_ms), (self.unattributed_count, self.unattributed_longest_wait_ms)]
            .into_iter()
            .all(|(members, longest)| {
                longest.is_none_or(|wait| members.get() > 0 && wait.get() >= u64::from(self.minimum_wait_ms))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workers(known: (u64, Option<u64>), unknown: (u64, Option<u64>)) -> QueueSample {
        QueueSample {
            kind: QueueKind::WorkerTasks,
            count: Counter::new(known.0),
            scope: culprit_model::MeasurementScope::Database,
            unattributed_count: Counter::new(unknown.0),
            unattributed_longest_wait_ms: unknown.1.map(Counter::new),
            longest_wait_ms: known.1.map(Counter::new),
            minimum_wait_ms: 100,
        }
    }

    #[test]
    fn new_connections_wait_in_the_same_queue_as_the_tasks_of_this_database() {
        let source = QueueKind::WorkerTasks.source_id();
        for (known, unknown, everybody, longest) in [
            ((0, None), (3, Some(40_000)), 3, Some(40_000)),
            ((2, Some(500)), (3, Some(400)), 5, Some(500)),
            ((2, Some(500)), (0, None), 2, Some(500)),
            ((0, None), (3, None), 3, None),
        ] {
            let queue = workers(known, unknown);
            assert!(queue.is_valid());
            let lasts = longest.map(Duration::from_millis);
            let all = Extent { count: Some(everybody), ..Extent::lasting(lasts) };
            assert_eq!(queue.waiting_for_a_worker(source), Some(all));
        }
        assert_eq!(workers((0, None), (0, None)).waiting_for_a_worker(source), Some(Extent::times(0)));
        let memory = QueueSample { kind: QueueKind::MemoryGrants, ..workers((0, None), (3, Some(400))) };
        assert_eq!(memory.waiting_for_a_worker(memory.kind.source_id()), None);
        for wrong in [workers((0, None), (0, Some(400))), workers((0, None), (3, Some(99)))] {
            assert!(!wrong.is_valid(), "{wrong:?}");
        }
    }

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
