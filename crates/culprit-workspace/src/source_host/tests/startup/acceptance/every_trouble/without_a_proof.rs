//! The kinds of incidents that no test causes in a running collector yet, with the reason. `dev/budgets.toml` counts them,
//! and that number only goes down.
use culprit_model::EngineId;
use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL, YUGABYTE};

const NOBODY_ASKS: &str = "No standard schedule has the read that shows it, because nobody has approved its cost yet. The proof is written and \
                           waits for that.";

pub(super) const WITHOUT_A_PROOF: &[(EngineId, &str, &[&str])] = &[
    (MSSQL, NOBODY_ASKS, &["LoggedFailure", "ExtendedEvent", "AgentJobFailed"]),
    (
        MSSQL,
        "Its read is only asked as a question about an old transaction, and Core looks for incidents only in the answers that \
         nobody asked for. So it never opens.",
        &["TemporarySpace"],
    ),
    (
        MSSQL,
        "The report that shows it is read also while workers are short, but no incident opens from it in a running collector. \
         Nobody knows yet why.",
        &["WorkerQueue"],
    ),
    (
        MYSQL,
        NOBODY_ASKS,
        &[
            "ChannelStopped",
            "MysqlDigestRegression",
            "HeavyStatement",
            "FailingStatement",
            "LoggedFailure",
            "ConnectionRefusals",
            "InnodbPurgeBacklog",
            "InnodbWaits",
            "AutoIncrementBoundary",
            "ThreadPoolGroupStalled",
            "GaleraNonPrimary",
            "GaleraDisconnected",
        ],
    ),
    (
        MYSQL,
        "The proof is written, and in a running collector its scripted server doesn't answer yet.",
        &["GroupMemberUnreachable", "GroupMemberError", "GroupMemberGone", "ReplicationMemberChange"],
    ),
    (YUGABYTE, NOBODY_ASKS, &["YsqlStorageWait", "TserverMemoryLimit", "TempFileLimit", "YsqlTermination"]),
    (
        CLICKHOUSE,
        "No scripted server speaks as ClickHouse does, and no test lets the collector run with a real one.",
        &[
            "SustainedCpu",
            "LowMemoryHeadroom",
            "GrowingMergeQueue",
            "GlobalWorkerQueueDelay",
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
];
