//! The kinds of cases that no scheduled read opens yet, by the read that would show them first and the reason why it doesn't
//! run by itself. `dev/budgets.toml` counts them, and that number only goes down.
use culprit_model::EngineId;
use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES, YUGABYTE};

const NOT_MEASURED: &str = "Nobody has measured what it costs.";
const NOT_REPEATED: &str =
    "Nobody has measured what it costs, and it is declared as an answer to a question, so no schedule takes it.";

pub(super) const NOT_SCHEDULED: &[(EngineId, &str, &str, &[&str])] = &[
    (POSTGRES, "postgres.replication", NOT_MEASURED, &["SlotLost"]),
    (POSTGRES, "postgres.cleanup", NOT_MEASURED, &["PostgresCleanupHorizon"]),
    (POSTGRES, "postgres.operational", NOT_MEASURED, &["PostgresReplicationErrors", "ChecksumFailure"]),
    (POSTGRES, "postgres.instance-operational", NOT_MEASURED, &["ArchiveFailure"]),
    (POSTGRES, "postgres.sequences", NOT_MEASURED, &["SequenceBoundary"]),
    (POSTGRES, "postgres.timescale-jobs", NOT_MEASURED, &["TimescaleMaterializationLate", "TimescaleJobFailed"]),
    (POSTGRES, "the log file", "Only an operator knows where the files are.", &["LoggedFailure"]),
    (
        YUGABYTE,
        "yugabyte.operational",
        NOT_MEASURED,
        &["YsqlStorageWait", "YsqlTermination", "TserverMemoryLimit", "TempFileLimit"],
    ),
    (MYSQL, "mysql.replication", NOT_MEASURED, &["ChannelStopped"]),
    (MYSQL, "mysql.statement-counters", NOT_MEASURED, &["HeavyStatement", "FailingStatement", "MysqlDigestRegression"]),
    (MYSQL, "mysql.operational", NOT_MEASURED, &["ConnectionRefusals", "InnodbPurgeBacklog", "InnodbWaits"]),
    (MYSQL, "mysql.native-failures", NOT_MEASURED, &["LoggedFailure"]),
    (MYSQL, "mysql.sequences", NOT_REPEATED, &["AutoIncrementBoundary"]),
    (MYSQL, "mariadb.thread-pool", NOT_REPEATED, &["ThreadPoolGroupStalled"]),
    (MYSQL, "mariadb.galera", NOT_REPEATED, &["GaleraNonPrimary", "GaleraDisconnected", "ReplicationMemberChange"]),
    (
        MSSQL,
        "mssql.instance-activity",
        NOT_MEASURED,
        &[
            "LockWait",
            "LongRequest",
            "ClientWait",
            "RequestMemory",
            "CompilationAdmission",
            "WorkerStarvation",
            "LogRateGovernance",
            "PageWait",
        ],
    ),
    (MSSQL, "mssql.agent-jobs", NOT_MEASURED, &["AgentJobFailed"]),
    (MSSQL, "mssql.native-failures", NOT_REPEATED, &["LoggedFailure", "ExtendedEvent"]),
    (
        MSSQL,
        "mssql.database-native-failures",
        "Only Azure SQL Database answers it, so no server of ours can measure it, and no schedule takes it.",
        &["LoggedFailure", "ExtendedEvent"],
    ),
];
