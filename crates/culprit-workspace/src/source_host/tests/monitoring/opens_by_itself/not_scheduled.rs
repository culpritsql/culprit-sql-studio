//! The kinds of cases that no scheduled read opens yet, by the read that would show them first and the reason why it doesn't
//! run by itself. `dev/budgets.toml` counts them, and that number only goes down.
use culprit_model::EngineId;
use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES, YUGABYTE};

const NOT_MEASURED: &str = "Nobody has measured what it costs.";
const NOT_REPEATED: &str =
    "Nobody has measured what it costs, and it is declared as an answer to a question, so no schedule takes it.";
/// The server shows them, and no code opens a case about them.
pub(super) const NOTHING_YET: &str = "nothing yet";
const NO_RULE: &str = "The poll shows ClientWrite. No rule says yet when that is a client that has stopped.";
const NO_LOG: &str = "Culprit doesn't read the log of a YugabyteDB node.";

pub(super) const NOT_SCHEDULED: &[(EngineId, &str, &str, &[&str])] = &[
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
    (MYSQL, "mysql.sequences", NOT_MEASURED, &["AutoIncrementBoundary"]),
    (MYSQL, "mariadb.thread-pool", NOT_MEASURED, &["ThreadPoolGroupStalled"]),
    (MYSQL, "mariadb.galera", NOT_MEASURED, &["GaleraNonPrimary", "GaleraDisconnected", "ReplicationMemberChange"]),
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
    (
        MYSQL,
        NOTHING_YET,
        "The server shows \"Sending to client\" and for how long. No rule says yet when that is a client that has stopped.",
        &["ClientWait"],
    ),
    (POSTGRES, NOTHING_YET, NO_RULE, &["ClientWait"]),
    (YUGABYTE, NOTHING_YET, NO_RULE, &["ClientWait"]),
    (YUGABYTE, NOTHING_YET, NO_LOG, &["Deadlock", "LoggedFailure"]),
];
