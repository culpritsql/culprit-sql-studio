//! The kinds of cases that no scheduled read opens yet, by the read that would show them first and the reason why it doesn't
//! run by itself. `dev/budgets.toml` counts them, and that number only goes down.
use culprit_model::EngineId;
use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES, YUGABYTE};

const NOT_MEASURED: &str = "Nobody has measured what it costs.";
/// The server shows them, and no code opens a case about them.
pub(super) const NOTHING_YET: &str = "nothing yet";
const NO_LOG: &str = "Culprit doesn't read the log of a YugabyteDB node.";

pub(in crate::source_host::tests::monitoring) const NOT_SCHEDULED: &[(EngineId, &str, &str, &[&str])] = &[
    (POSTGRES, "the log file", "Only an operator knows where the files are.", &["LoggedFailure"]),
    (
        MYSQL,
        "mysql.statement-counters",
        "It doesn't bring the texts of its statements yet, so nobody could read which one it is.",
        &["HeavyStatement", "FailingStatement", "MysqlDigestRegression"],
    ),
    (
        MYSQL,
        "mysql.sequences",
        "On MariaDB, its one statement about all tables takes too long if there are many.",
        &["AutoIncrementBoundary"],
    ),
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
    (YUGABYTE, NOTHING_YET, NO_LOG, &["Deadlock", "LoggedFailure"]),
];
