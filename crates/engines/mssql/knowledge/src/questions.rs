//! What SQL Server is asked about a case, and which of its reads no case asks for.
use crate::{
    diagnostic_incident::MssqlDiagnosticIncident,
    diagnostic_signal::{MssqlDiagnosticSignal, original::MssqlOriginalCondition},
};
use culprit_protocol::recipes::{Asks, Opener, Questions, SharedTrigger};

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
                "mssql.agent-jobs",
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
            Opener::Read("mssql.activity"),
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
            Opener::Read("mssql.instance-activity"),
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
        (Opener::Read("mssql.page-wait-tasks"), &["PageTaskWait"]),
        (Opener::Read("mssql.deadlock-history"), &["Deadlock"]),
        (Opener::Read("mssql.system-health-deadlocks"), &["Deadlock"]),
        (Opener::Read("mssql.query-history"), &["HeavyStatement", "FailingStatement"]),
        (Opener::Read("mssql.native-failures"), &["LoggedFailure", "ExtendedEvent"]),
        (Opener::Read("mssql.database-native-failures"), &["LoggedFailure", "ExtendedEvent"]),
        (Opener::Read("mssql.operational"), &["WorkerQueue"]),
        (Opener::Read("mssql.shared-operational"), &["WorkerQueue"]),
        (Opener::Read("mssql.pool-operational"), &["WorkerQueue"]),
        (Opener::Read("mssql.memory-failures"), &["OutOfMemory"]),
        (Opener::Read("mssql.cleanup"), &["CleanupBoundary"]),
        (Opener::Read("mssql.task-space"), &["TemporarySpace"]),
        (Opener::Read("mssql.replication"), &["MovementSuspended"]),
        (Opener::Read("mssql.agent-jobs"), &["AgentJobFailed"]),
    ],
};
