//! The kinds of incidents that no test causes in a running collector yet, with the reason. `dev/budgets.toml` counts them,
//! and that number only goes down.
use culprit_model::EngineId;
use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, YUGABYTE};

const NOBODY_ASKS: &str = "No standard schedule has the read that shows it, because nobody has approved its cost yet. The proof is written and \
                           waits for that.";

pub(super) const WITHOUT_A_PROOF: &[(EngineId, &str, &[&str])] = &[
    (MSSQL, NOBODY_ASKS, &["AgentJobFailed"]),
    (
        MSSQL,
        "Its read is only asked as a question about an old transaction, and Core looks for incidents only in the answers that \
         nobody asked for. So it never opens.",
        &["TemporarySpace"],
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
        YUGABYTE,
        NOBODY_ASKS,
        &["YsqlStorageWait", "YsqlLockWait", "TserverMemoryLimit", "TempFileLimit", "YsqlTermination"],
    ),
];
