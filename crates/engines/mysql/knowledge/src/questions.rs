//! What MySQL and MariaDB are asked about a case, and which of their reads no case asks for.
use crate::diagnostic_incident::MysqlDiagnosticIncident;
use culprit_protocol::recipes::{Asks, Opener, Questions, SharedTrigger};

/// What a host registers for MySQL and MariaDB.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LockWait => Asks::Reads(&["mysql.blocking", "mysql.metadata-lock-context"]),
        SharedTrigger::LongRequest => Asks::Reads(&["mysql.current-request-work"]),
        SharedTrigger::ClientWait => {
            Asks::Nothing { reason: "MySQL shows no memory or rows of a request that waits for its client." }
        }
        // The server counts the failed runs of a statement, and doesn't keep their errors with it.
        SharedTrigger::Deadlock
        | SharedTrigger::LoggedFailure
        | SharedTrigger::HeavyStatement
        | SharedTrigger::FailingStatement => Asks::OwnReport,
    },
    own: &[MysqlDiagnosticIncident::ASKS],
    unasked: &[
        (
            "Nobody has measured what it costs on a busy server. An operator can approve and schedule it.",
            &[
                "mysql.runtime-distributions",
                "mysql.session-memory",
                "mariadb.galera",
                "mariadb.thread-pool",
                "mysql.jobs",
                "mysql.statement-definitions",
                "mysql.cleanup",
            ],
        ),
        (
            "Only a scan compares the schema.",
            &[
                "mysql.columns",
                "mysql.foreign-keys",
                "mysql.check-constraints",
                "mysql.objects",
                "mysql.triggers",
                "mysql.partitions",
                "mysql.statistics",
                "mysql.sequences",
            ],
        ),
    ],
    opened_by: &[
        (Opener::Read("mysql.activity"), &["LockWait", "LongRequest", "ClientWait"]),
        (Opener::Read("mysql.deadlock-history"), &["Deadlock"]),
        (Opener::Read("mysql.native-failures"), &["LoggedFailure"]),
        (Opener::Read("mysql.statement-counters"), &["HeavyStatement", "FailingStatement", "MysqlDigestRegression"]),
        (Opener::Read("mysql.replication"), &["ChannelStopped"]),
        (Opener::Read("mysql.operational"), &["ConnectionRefusals", "InnodbPurgeBacklog", "InnodbWaits"]),
        (Opener::Read("mysql.sequences"), &["AutoIncrementBoundary"]),
        (
            Opener::Read("mysql.group-replication"),
            &["GroupMemberUnreachable", "GroupMemberError", "GroupMemberGone", "ReplicationMemberChange"],
        ),
        (Opener::Read("mariadb.galera"), &["GaleraNonPrimary", "GaleraDisconnected", "ReplicationMemberChange"]),
        (Opener::Read("mariadb.thread-pool"), &["ThreadPoolGroupStalled"]),
    ],
};
