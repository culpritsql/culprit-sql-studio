//! What SQL Server is asked about a case, and which of its reads no case asks for.
use crate::{
    capture_recipes::{CaptureRead, DECLARED},
    diagnostic_incident::MssqlDiagnosticIncident,
    diagnostic_signal::{MssqlDiagnosticSignal, original::MssqlOriginalCondition},
};
use culprit_model::Result;
use culprit_protocol::recipes::{Asks, First, Opener, Questions, SharedTrigger};

const NOT_MEASURED: &str =
    "Nobody has measured what it costs on a busy server. An operator can approve and schedule it.";

/// Which compilations of a query failed or took long. The one read about an hour of a statement.
pub(crate) const COMPILATIONS: &str = "mssql.query-compilation";

/// What a host registers for SQL Server.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LockWait => Asks::Reads(&["mssql.blocking-statements", "mssql.blocking"]),
        // The waiting tasks come first, because each of them waits only for a moment. The plan needs the answer about the
        // request's work.
        SharedTrigger::LongRequest => Asks::Reads(&[
            "mssql.page-wait-tasks",
            "mssql.current-request-work",
            "mssql.readable-secondary-recovery",
            "mssql.retained-plans",
            "mssql.current-execution-profile",
        ]),
        SharedTrigger::ClientWait => Asks::Reads(&["mssql.current-request-memory"]),
        // Runs can fail because the query was compiled for other values, or never got its plan.
        SharedTrigger::FailingStatement => Asks::Reads(&[COMPILATIONS]),
        SharedTrigger::Deadlock | SharedTrigger::LoggedFailure | SharedTrigger::HeavyStatement => Asks::OwnReport,
    },
    own: &[MssqlDiagnosticSignal::ASKS, MssqlOriginalCondition::ASKS, MssqlDiagnosticIncident::ASKS],
    unasked: &[
        (
            NOT_MEASURED,
            &[
                "mssql.managed-instance-resource-history",
                "mssql.process-cpu",
                "mssql.numa-nodes",
                "mssql.database-performance-counters",
                "mssql.suspect-pages",
                "mssql.tuning",
                "mssql.cdc",
                "mssql.change-feed",
                "mssql.backup-history",
                "mssql.native-failures",
                "mssql.database-native-failures",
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
    opened_by: &[
        (
            Opener::Read("mssql.activity", First::Anywhere("Nobody has looked yet at which rows a cut list keeps.")),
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
        (
            Opener::Read(
                "mssql.instance-activity",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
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
        (
            Opener::Read(
                "mssql.page-wait-tasks",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["PageTaskWait"],
        ),
        (
            Opener::Read(
                "mssql.deadlock-history",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["Deadlock"],
        ),
        (
            Opener::Read(
                "mssql.system-health-deadlocks",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["Deadlock"],
        ),
        (
            Opener::Read(
                "mssql.query-history",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["HeavyStatement", "FailingStatement"],
        ),
        (
            Opener::Read(
                "mssql.native-failures",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["LoggedFailure", "ExtendedEvent"],
        ),
        (
            Opener::Read(
                "mssql.database-native-failures",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["LoggedFailure", "ExtendedEvent"],
        ),
        (
            Opener::Read("mssql.operational", First::Anywhere("Nobody has looked yet at which rows a cut list keeps.")),
            &["WorkerQueue"],
        ),
        (
            Opener::Read(
                "mssql.shared-operational",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["WorkerQueue"],
        ),
        (
            Opener::Read(
                "mssql.pool-operational",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["WorkerQueue"],
        ),
        (
            Opener::Read(
                "mssql.memory-failures",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            ),
            &["OutOfMemory"],
        ),
        (
            Opener::Read("mssql.cleanup", First::Anywhere("Nobody has looked yet at which rows a cut list keeps.")),
            &["CleanupBoundary"],
        ),
        (
            Opener::Read("mssql.task-space", First::Anywhere("Nobody has looked yet at which rows a cut list keeps.")),
            &["TemporarySpace"],
        ),
        (
            Opener::Read("mssql.replication", First::Anywhere("Nobody has looked yet at which rows a cut list keeps.")),
            &["MovementSuspended"],
        ),
        (Opener::Read("mssql.agent-jobs", First::Sorted("first_ones.place")), &["AgentJobFailed"]),
    ],
    statements: |recipe| {
        let read = DECLARED.iter().filter(|read| read.id == recipe);
        Ok(read.map(CaptureRead::every_statement).collect::<Result<Vec<_>>>()?.concat())
    },
};
