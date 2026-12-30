//! What MySQL and MariaDB are asked about a case, and which of their reads no case asks for.
use crate::{
    diagnostic_incident::MysqlDiagnosticIncident, read_request::ReadDeclaration, reads::capture::recipes::DECLARED,
};
use culprit_model::Result;
use culprit_protocol::recipes::{Asks, First, Opener, Questions, SharedTrigger};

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
        (
            Opener::Read("mysql.activity", First::Anywhere("Nobody has looked yet at which rows a cut list keeps.")),
            &["LockWait", "LongRequest", "ClientWait"],
        ),
        (Opener::Read("mysql.deadlock-history", First::All("The server keeps only its last deadlock.")), &["Deadlock"]),
        (
            Opener::Read(
                "mysql.native-failures",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["LoggedFailure"],
        ),
        (
            Opener::Read(
                "mysql.statement-counters",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["HeavyStatement", "FailingStatement", "MysqlDigestRegression"],
        ),
        (
            Opener::Read("mysql.replication", First::Anywhere("Nobody has looked yet at which rows a cut list keeps.")),
            &["ChannelStopped"],
        ),
        (
            Opener::Read("mysql.operational", First::Anywhere("Nobody has looked yet at which rows a cut list keeps.")),
            &["ConnectionRefusals", "InnodbPurgeBacklog", "InnodbWaits"],
        ),
        (
            Opener::Read("mysql.sequences", First::Anywhere("Nobody has looked yet at which rows a cut list keeps.")),
            &["AutoIncrementBoundary"],
        ),
        (
            Opener::Read(
                "mysql.group-replication",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["GroupMemberUnreachable", "GroupMemberError", "GroupMemberGone", "ReplicationMemberChange"],
        ),
        (
            Opener::Read("mariadb.galera", First::Anywhere("Nobody has looked yet at which rows a cut list keeps.")),
            &["GaleraNonPrimary", "GaleraDisconnected", "ReplicationMemberChange"],
        ),
        (
            Opener::Read(
                "mariadb.thread-pool",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["ThreadPoolGroupStalled"],
        ),
    ],
    statements: |recipe| {
        let read = DECLARED.iter().filter(|read| read.id == recipe);
        Ok(read.map(ReadDeclaration::every_statement).collect::<Result<Vec<_>>>()?.concat())
    },
};
