//! What MySQL and MariaDB are asked about a case, and which of their reads no case asks for.
use crate::{
    diagnostic_incident::MysqlDiagnosticIncident, read_request::ReadDeclaration, reads::capture::recipes::DECLARED,
};
use culprit_model::Result;
use culprit_protocol::recipes::{Asks, CaseReads, First, Opener, Questions, SharedTrigger};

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
        SharedTrigger::LongRequest => CaseReads { opened_by: POLL, asks: Asks::Reads(&["mysql.current-request-work"]) },
        SharedTrigger::ClientWait => CaseReads {
            opened_by: &[Opener::NotYet {
                gap: "Its poll shows \"Sending to client\" with the seconds, and no rule says when a client has stopped.",
            }],
            asks: Asks::Nothing { reason: "No case of it is opened yet." },
        },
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
    statements: |recipe| {
        let read = DECLARED.iter().filter(|read| read.id == recipe);
        Ok(read.map(ReadDeclaration::every_statement).collect::<Result<Vec<_>>>()?.concat())
    },
};
