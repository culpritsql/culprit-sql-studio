//! What SQL Server is asked about a case, and which of its reads no case asks for.
use crate::{
    capture_recipes::{CaptureRead, DECLARED},
    diagnostic_incident::MssqlDiagnosticIncident,
    diagnostic_signal::{MssqlDiagnosticSignal, original::MssqlOriginalCondition},
};
use culprit_protocol::recipes::{Asks, CaseReads, First, Opener, Questions, SentByRead, SharedTrigger};

const NOT_MEASURED: &str =
    "Nobody has measured what it costs on a busy server. An operator can approve and schedule it.";

/// Which compilations of a query failed or took long. The one read about an hour of a statement.
pub(crate) const COMPILATIONS: &str = "mssql.query-compilation";

/// The poll of one database, and the one of the whole server. The roster of sessions decides who has a place in them.
pub(crate) const POLLS: &[Opener] =
    &[Opener::Read("mssql.activity", THE_ROSTER), Opener::Read("mssql.instance-activity", THE_ROSTER)];
const THE_ROSTER: First = First::All(
    "One statement lists every session. Those that hold others up, wait or run come first, and a list that is cut says so.",
);
/// The event sessions of the server, and the one of a database.
pub(crate) const FAILURES: &[Opener] = &[
    Opener::Read(
        "mssql.native-failures",
        First::All("The files are read from their end, and a list that is cut says since when it is complete."),
    ),
    Opener::Read(
        "mssql.database-native-failures",
        First::All("The newest ones that fit are kept, and a list that is cut says since when it is complete."),
    ),
];
const QUERY_HISTORY: &[Opener] = &[Opener::Read(
    "mssql.query-history",
    First::All("An hour is read page by page to its end. One that needs too many pages is a gap."),
)];

/// What a host registers for SQL Server.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LockWait => {
            CaseReads { opened_by: POLLS, asks: Asks::Reads(&["mssql.blocking", "mssql.blocking-statements"]) }
        }
        // The waiting tasks come first, because each of them waits only for a moment. The plan needs the answer about the
        // request's work. If the request ended before anybody looked, its plan can still be in the cache.
        SharedTrigger::LongRequest => CaseReads {
            opened_by: POLLS,
            asks: Asks::Reads(&[
                "mssql.page-wait-tasks",
                "mssql.current-request-work",
                "mssql.readable-secondary-recovery",
                "mssql.retained-plans",
                "mssql.current-execution-profile",
                "mssql.statement-definitions",
            ]),
        },
        SharedTrigger::ClientWait => {
            let asks = Asks::Reads(&["mssql.current-request-work", "mssql.current-request-memory"]);
            CaseReads { opened_by: POLLS, asks }
        }
        SharedTrigger::Deadlock => CaseReads {
            opened_by: &[
                Opener::Read(
                    "mssql.deadlock-history",
                    First::All("The memory of the session is read as a whole. If it is too large, the time is a gap."),
                ),
                Opener::Read(
                    "mssql.system-health-deadlocks",
                    First::All(
                        "The newest ones come first, and the next reads get those that this one had no time for.",
                    ),
                ),
            ],
            asks: Asks::OwnReport,
        },
        SharedTrigger::LoggedFailure => CaseReads { opened_by: FAILURES, asks: Asks::OwnReport },
        SharedTrigger::HeavyStatement => CaseReads { opened_by: QUERY_HISTORY, asks: Asks::OwnReport },
        // Runs can fail because the query was compiled for other values, or never got its plan.
        SharedTrigger::FailingStatement => CaseReads { opened_by: QUERY_HISTORY, asks: Asks::Reads(&[COMPILATIONS]) },
    },
    own: &[MssqlDiagnosticSignal::CASES, MssqlOriginalCondition::CASES, MssqlDiagnosticIncident::CASES],
    unasked: &[
        (
            NOT_MEASURED,
            &[
                "mssql.managed-instance-resource-history",
                "mssql.process-cpu",
                "mssql.numa-nodes",
                "mssql.database-performance-counters",
                "mssql.tuning",
                "mssql.cdc",
                "mssql.change-feed",
                "mssql.backup-history",
                "mssql.statement-grants",
                "mssql.cached-runtime",
                "mssql.cached-definitions",
                "mssql.resource-pool-settings",
            ],
        ),
        (
            "The poll shows the same waits, and the case of the page asks for what stands behind them.",
            &["mssql.page-wait-targets", "mssql.shared-tempdb-page-wait-targets"],
        ),
        (
            "A person chooses the table or the cache entry that it is about.",
            &[
                "mssql.cache-entry-memory",
                "mssql.table-memory",
                "mssql.columnstore-rowgroups",
                "mssql.full-text-populations",
            ],
        ),
    ],
    sent: || {
        let sent = |read: &CaptureRead| Ok(SentByRead { id: read.id, statements: read.every_statement()? });
        DECLARED.iter().map(sent).collect()
    },
};

#[cfg(test)]
mod tests;
