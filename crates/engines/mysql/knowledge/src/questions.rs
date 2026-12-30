//! What MySQL and MariaDB are asked about a case, and which of their reads no case asks for.
use crate::{
    diagnostic_incident::MysqlDiagnosticIncident, read_request::ReadDeclaration, reads::capture::recipes::DECLARED,
};
use culprit_protocol::recipes::{Asks, CaseReads, First, Opener, Questions, SentByRead, SharedTrigger};

/// The kinds of sessions, and in each of them the oldest first.
const POLL: &[Opener] = &[Opener::Read("mysql.activity", First::Sorted("kind=4 OR place>50,kind,place"))];
/// The digests get their places by each kind of work, also by their failed runs.
pub(crate) const STATEMENT_COUNTERS: &[Opener] =
    &[Opener::Read("mysql.statement-counters", First::Picked("ROW_NUMBER() OVER (ORDER BY SUM_ERRORS DESC)"))];
pub(crate) const OPERATIONAL: &[Opener] =
    &[Opener::Read("mysql.operational", First::All("The read asks for each of these counters by its name."))];
pub(crate) const GROUP_REPLICATION: Opener =
    Opener::Read("mysql.group-replication", First::All("A group has at most nine members."));
pub(crate) const GALERA: Opener =
    Opener::Read("mariadb.galera", First::All("A server answers only for itself, with a fixed list of values."));

/// What a host registers for MySQL and MariaDB.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LockWait => {
            CaseReads { opened_by: POLL, asks: Asks::Reads(&["mysql.blocking", "mysql.metadata-lock-context"]) }
        }
        // Both ask what the request runs and how far it is. With 60 seconds for `net_write_timeout`, which is the default, the
        // server ends the statement of a client that has stopped 56 to 60 seconds after its last row. No two looks see it
        // then, so the case only opens for a session with a higher limit.
        SharedTrigger::LongRequest | SharedTrigger::ClientWait => {
            CaseReads { opened_by: POLL, asks: Asks::Reads(&["mysql.current-request-work"]) }
        }
        SharedTrigger::Deadlock => CaseReads {
            opened_by: &[Opener::Read(
                "mysql.deadlock-history",
                First::All("The server keeps only its last deadlock."),
            )],
            asks: Asks::OwnReport,
        },
        SharedTrigger::LoggedFailure => CaseReads {
            opened_by: &[Opener::Read(
                "mysql.native-failures",
                First::Sorted(
                    "PRIO<>'Error', ROW_NUMBER() OVER (PARTITION BY PRIO<>'Error', ERROR_CODE ORDER BY LOGGED DESC)",
                ),
            )],
            asks: Asks::OwnReport,
        },
        // The server counts the failed runs of a statement, and doesn't keep their errors with it.
        SharedTrigger::HeavyStatement | SharedTrigger::FailingStatement => {
            CaseReads { opened_by: STATEMENT_COUNTERS, asks: Asks::OwnReport }
        }
    },
    own: &[MysqlDiagnosticIncident::CASES],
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
    sent: || {
        let sent = |read: &ReadDeclaration| Ok(SentByRead { id: read.id, statements: read.every_statement()? });
        DECLARED.iter().map(sent).collect()
    },
};
