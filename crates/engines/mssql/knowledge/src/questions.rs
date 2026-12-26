//! What SQL Server is asked about a case, and which of its reads no case asks for.
use crate::{
    diagnostic_incident::MssqlDiagnosticIncident,
    diagnostic_signal::{MssqlDiagnosticSignal, original::MssqlOriginalCondition},
};
use culprit_protocol::{
    asks,
    recipes::{Asks, Questions, SharedTrigger},
};

asks!(MssqlDiagnosticSignal {
    PageWait => Asks::Reads(&[
        "mssql.focused-page-wait",
        "mssql.focused-shared-tempdb-page-wait",
        "mssql.focused-page-wait-writers",
    ]),
    PageTaskWait => Asks::Reads(&["mssql.focused-page-task-holders"]),
    RequestMemory => Asks::Reads(&["mssql.focused-request-memory"]),
    LogRateGovernance => Asks::Reads(&["mssql.blocking", "mssql.hyperscale-log-components"]),
    CompilationAdmission => Asks::Reads(&[
        "mssql.focused-compiler-admission",
        "mssql.focused-shared-compiler-admission",
        "mssql.query-compilation",
    ]),
    WorkerStarvation => Asks::Reads(&["mssql.worker-starvation", "mssql.blocking"]),
});

asks!(MssqlOriginalCondition {
    OutOfMemory => Asks::OwnReport,
    WorkerQueue => Asks::Reads(&["mssql.worker-starvation"]),
    ExtendedEvent => Asks::OwnReport,
    CleanupBoundary => Asks::Reads(&["mssql.task-space"]),
    TemporarySpace => Asks::OwnReport,
});

asks!(MssqlDiagnosticIncident {
    MovementSuspended => Asks::OwnReport,
    AgentJobFailed => Asks::OwnReport,
});

const NOT_MEASURED: &str =
    "Nobody has measured what it costs on a busy server. An operator can approve and schedule it.";

/// What a host registers for SQL Server.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LockWait => Asks::Reads(&["mssql.blocking"]),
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
        SharedTrigger::FailingStatement => Asks::Reads(&["mssql.query-compilation"]),
        SharedTrigger::Deadlock | SharedTrigger::HeavyStatement => Asks::OwnReport,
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
                crate::suspect_pages::READ.recipe.id,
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
        (
            "No case knows yet when a statement needs its text and plan from the plan cache.",
            &["mssql.statement-definitions"],
        ),
    ],
};
