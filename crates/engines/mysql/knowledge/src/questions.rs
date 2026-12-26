//! What MySQL and MariaDB are asked about a case, and which of their reads no case asks for.
use crate::diagnostic_incident::MysqlDiagnosticIncident;
use culprit_protocol::{
    asks,
    recipes::{Asks, Questions, SharedTrigger},
};

asks!(MysqlDiagnosticIncident {
    ChannelStopped => Asks::OwnReport,
    MysqlDigestRegression => Asks::OwnReport,
    ConnectionRefusals => Asks::OwnReport,
    InnodbPurgeBacklog => Asks::OwnReport,
    InnodbWaits => Asks::OwnReport,
    ReplicationMemberChange => Asks::OwnReport,
    AutoIncrementBoundary => Asks::OwnReport,
    ThreadPoolGroupStalled => Asks::OwnReport,
    GaleraNonPrimary => Asks::OwnReport,
    GaleraDisconnected => Asks::OwnReport,
    GroupMemberUnreachable => Asks::OwnReport,
    GroupMemberError => Asks::OwnReport,
    GroupMemberGone => Asks::Reads(&["mysql.group-member-log"]),
});

/// What a host registers for MySQL and MariaDB.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LockWait => Asks::Reads(&["mysql.blocking", "mysql.metadata-lock-context"]),
        SharedTrigger::LongRequest => Asks::Reads(&["mysql.current-request-work"]),
        SharedTrigger::ClientWait => {
            Asks::Nothing { reason: "MySQL shows no memory or rows of a request that waits for its client." }
        }
        // The server counts the failed runs of a statement, and doesn't keep their errors with it.
        SharedTrigger::Deadlock | SharedTrigger::HeavyStatement | SharedTrigger::FailingStatement => Asks::OwnReport,
    },
    own: &[MysqlDiagnosticIncident::ASKS],
    unasked: &[
        (
            "Nobody has measured what it costs on a busy server. An operator can approve and schedule it.",
            &[
                "mysql.runtime-distributions",
                "mysql.session-memory",
                "mysql.group-replication",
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
                "mysql.tables",
                "mysql.indexes",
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
};
