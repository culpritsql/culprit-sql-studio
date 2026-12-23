//! The reads a built-in profile can admit. `safety` resolves each one to its SQL templates.

#[derive(Clone, Copy)]
pub enum GuardedRead {
    /// The recipe's row says what it sends.
    Declared(&'static crate::safety::DeclaredSql),
    Activity,
    Catalog(crate::catalog::capture::CatalogRead),
    MissingIndexes,
    PlanCacheSummary,
    Replication,
    QueryHistory,
    ResourceHistory,
    PoolResourceHistory,
    PoolOperational,
    DeadlockHistory,
    Settings,
    Cleanup,
    Operational,
    MemoryFailures,
    WaitCounters,
    Blocking,
    CacheEntryMemory,
    CurrentExecutionProfile,
    ReadableSecondaryRecovery,
    HyperscaleLogComponents,
    CurrentRequestWork,
    RetainedPlans,
    QueryCompilation,
    SystemHealthDeadlocks,
    SharedOperational,
    InstanceWaitCounters,
}
