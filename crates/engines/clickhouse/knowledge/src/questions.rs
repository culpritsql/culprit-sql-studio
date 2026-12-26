//! What ClickHouse is asked about a case.
use crate::evidence::ClickHouseIncident;
use culprit_protocol::{
    asks,
    recipes::{Asks, Questions, SharedTrigger},
};

/// The log of finished queries has the statements behind it.
const RECORDED: Asks = Asks::Reads(&["clickhouse.recorded-execution"]);

asks!(ClickHouseIncident {
    SustainedCpu => Asks::OwnReport,
    LowMemoryHeadroom => Asks::OwnReport,
    GrowingMergeQueue => Asks::OwnReport,
    GlobalWorkerQueueDelay => Asks::OwnReport,
    MemoryLimit => RECORDED,
    PartsLimit => RECORDED,
    ConcurrencyLimit => RECORDED,
    TaskSchedulingFailure => RECORDED,
    DeadlockAvoided => RECORDED,
    Timeout => RECORDED,
    DiskSpace => RECORDED,
    Keeper => RECORDED,
    RejectedQuery => RECORDED,
    QueryLimit => RECORDED,
    ReplicaUnavailable => RECORDED,
    NetworkFailure => RECORDED,
    ReadOnlyWrite => RECORDED,
    MutationFailure => Asks::OwnReport,
    ReplicaReadOnly => Asks::OwnReport,
    ReplicaSessionExpired => Asks::OwnReport,
    ReplicationRetry => Asks::OwnReport,
    DistributedSendBlocked => Asks::OwnReport,
    ReplicaDelay => Asks::OwnReport,
    AsyncInsertFailure => Asks::OwnReport,
    MaterializedViewFailure => Asks::OwnReport,
    SlowMaterializedView => Asks::OwnReport,
    DistributedQueryRegression => RECORDED,
    ExternalSort => RECORDED,
    ExternalAggregation => RECORDED,
    ExternalJoin => RECORDED,
    ExternalDistinct => RECORDED,
    ExternalSet => RECORDED,
    PackedPartWriterSpill => RECORDED,
    MemoryOvercommitWait => RECORDED,
    WorkerQueueWait => RECORDED,
    CpuSlotWait => RECORDED,
    ThreadPoolLockWait => RECORDED,
    ReadWriteLockWait => RECORDED,
});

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
        SharedTrigger::HeavyStatement => Asks::OwnReport,
        SharedTrigger::FailingStatement => {
            Asks::Nothing { reason: "ClickHouse's query log opens these cases itself, and says why each run failed." }
        }
    },
    own: &[ClickHouseIncident::ASKS],
    unasked: &[],
};
