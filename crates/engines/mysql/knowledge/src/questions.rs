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
            ],
        ),
    ],
    opened_by: &[
        (
            Opener::Read(
                "mysql.activity",
                First::Sorted("CASE WHEN trx.trx_state='LOCK WAIT' OR t.PROCESSLIST_STATE IN ("),
            ),
            &["LockWait", "LongRequest", "ClientWait"],
        ),
        (Opener::Read("mysql.deadlock-history", First::All("The server keeps only its last deadlock.")), &["Deadlock"]),
        (
            Opener::Read(
                "mysql.native-failures",
                First::Sorted(
                    "PRIO<>'Error', ROW_NUMBER() OVER (PARTITION BY PRIO<>'Error', ERROR_CODE ORDER BY LOGGED DESC)",
                ),
            ),
            &["LoggedFailure"],
        ),
        (
            // The digests get their places by each kind of work, also by their failed runs.
            Opener::Read("mysql.statement-counters", First::Picked("ROW_NUMBER() OVER (ORDER BY SUM_ERRORS DESC)")),
            &["HeavyStatement", "FailingStatement", "MysqlDigestRegression"],
        ),
        (
            Opener::Read("mysql.replication", First::All("The server shows every channel that it has.")),
            &["ChannelStopped"],
        ),
        (
            Opener::Read("mysql.operational", First::All("The read asks for each of these counters by its name.")),
            &["ConnectionRefusals", "InnodbPurgeBacklog", "InnodbWaits"],
        ),
        (
            Opener::Read(
                "mysql.sequences",
                First::Sorted("t.AUTO_INCREMENT/CASE WHEN c.COLUMN_TYPE LIKE 'tinyint%unsigned%' THEN 255E0"),
            ),
            &["AutoIncrementBoundary"],
        ),
        (
            Opener::Read("mysql.group-replication", First::All("A group has at most nine members.")),
            &["GroupMemberUnreachable", "GroupMemberError", "GroupMemberGone", "ReplicationMemberChange"],
        ),
        (
            Opener::Read(
                "mariadb.galera",
                First::All("A server answers only for itself, with a fixed list of values."),
            ),
            &["GaleraNonPrimary", "GaleraDisconnected", "ReplicationMemberChange"],
        ),
        (
            Opener::Read(
                "mariadb.thread-pool",
                First::Sorted("IS_STALLED AND QUEUE_LENGTH > 0 DESC, QUEUE_LENGTH DESC"),
            ),
            &["ThreadPoolGroupStalled"],
        ),
    ],
    statements: |recipe| {
        let read = DECLARED.iter().filter(|read| read.id == recipe);
        Ok(read.map(ReadDeclaration::every_statement).collect::<Result<Vec<_>>>()?.concat())
    },
};
