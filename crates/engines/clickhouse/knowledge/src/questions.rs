//! What ClickHouse is asked about a case.
use crate::{evidence::ClickHouseIncident, reads::recipes};
use culprit_protocol::recipes::{Asks, First, Opener, Questions, SharedTrigger};

/// The log of finished queries has the statements behind it.
pub(crate) const RECORDED_EXECUTION: Asks = Asks::Reads(&["clickhouse.recorded-execution"]);

/// What a host registers for ClickHouse.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LongRequest => Asks::Reads(&["clickhouse.current-request-work"]),
        SharedTrigger::LockWait | SharedTrigger::Deadlock => {
            Asks::Nothing { reason: "ClickHouse has no row locks, and its poll shows no lock waits." }
        }
        SharedTrigger::ClientWait => {
            Asks::Nothing { reason: "ClickHouse doesn't show that a query waits for its client." }
        }
        SharedTrigger::LoggedFailure => Asks::Nothing {
            reason: "ClickHouse says in its query log which query failed, and Culprit reads no other log.",
        },
        SharedTrigger::HeavyStatement => Asks::OwnReport,
        SharedTrigger::FailingStatement => {
            Asks::Nothing { reason: "ClickHouse's query log opens these cases itself, and says why each run failed." }
        }
    },
    own: &[ClickHouseIncident::ASKS],
    unasked: &[],
    opened_by: &[
        (
            Opener::Read(
                "clickhouse.activity",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["LongRequest"],
        ),
        (
            Opener::Read(
                "clickhouse.node-health",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["SustainedCpu", "LowMemoryHeadroom", "GrowingMergeQueue", "GlobalWorkerQueueDelay"],
        ),
        (
            Opener::Read(
                "clickhouse.operational",
                First::Anywhere("Mutations and the replication queue are cut by the names of their tables."),
            ),
            &[
                "HeavyStatement",
                "MemoryLimit",
                "PartsLimit",
                "ConcurrencyLimit",
                "TaskSchedulingFailure",
                "DeadlockAvoided",
                "Timeout",
                "DiskSpace",
                "Keeper",
                "RejectedQuery",
                "QueryLimit",
                "ReplicaUnavailable",
                "NetworkFailure",
                "ReadOnlyWrite",
                "MutationFailure",
                "ReplicaReadOnly",
                "ReplicaSessionExpired",
                "ReplicationRetry",
                "DistributedSendBlocked",
                "ReplicaDelay",
                "AsyncInsertFailure",
                "MaterializedViewFailure",
                "SlowMaterializedView",
                "DistributedQueryRegression",
                "ExternalSort",
                "ExternalAggregation",
                "ExternalJoin",
                "ExternalDistinct",
                "ExternalSet",
                "PackedPartWriterSpill",
                "MemoryOvercommitWait",
                "WorkerQueueWait",
                "CpuSlotWait",
                "ThreadPoolLockWait",
                "ReadWriteLockWait",
            ],
        ),
        (Opener::Nothing { reason: "ClickHouse has no row locks." }, &["LockWait", "Deadlock"]),
        (Opener::Nothing { reason: "ClickHouse doesn't show that a query waits for its client." }, &["ClientWait"]),
        (
            Opener::Nothing { reason: "ClickHouse's query log says for each kind of failure which runs had it." },
            &["LoggedFailure", "FailingStatement"],
        ),
    ],
    statements: |recipe| {
        let read = recipes().filter(|read| read.id == recipe);
        Ok(read.flat_map(|read| read.templates().map(str::to_owned).collect::<Vec<_>>()).collect())
    },
};
