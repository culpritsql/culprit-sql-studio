//! Recipe identity and purpose are available without installing native SQL readers.
use culprit_protocol::RecipePurpose;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardedRead {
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
    FocusedCompilerAdmission,
    FocusedSharedCompilerAdmission,
    FocusedRequestMemory,
    CurrentRequestMemory,
    FocusedPageWait,
    FocusedSharedTempDbPageWait,
    FocusedPageTaskHolders,
    FocusedPageWaitWriters,
    PageWaitTasks,
    HyperscaleLogComponents,
    CurrentRequestWork,
    RetainedPlans,
    TaskSpace,
    QueryCompilation,
    WorkerStarvation,
    SystemHealthDeadlocks,
    SharedOperational,
    InstanceWaitCounters,
}

impl GuardedRead {
    pub fn purpose(self) -> RecipePurpose {
        use GuardedRead::*;
        match self {
            Activity
            | Catalog(_)
            | MissingIndexes
            | PlanCacheSummary
            | Replication
            | QueryHistory
            | ResourceHistory
            | PoolResourceHistory
            | PoolOperational
            | DeadlockHistory
            | SystemHealthDeadlocks
            | Settings
            | Cleanup
            | Operational
            | SharedOperational
            | MemoryFailures
            | WaitCounters
            | InstanceWaitCounters => RecipePurpose::Baseline,
            Blocking
            | CacheEntryMemory
            | CurrentExecutionProfile
            | ReadableSecondaryRecovery
            | FocusedCompilerAdmission
            | FocusedSharedCompilerAdmission
            | FocusedRequestMemory
            | CurrentRequestMemory
            | FocusedPageWait
            | FocusedSharedTempDbPageWait
            | FocusedPageTaskHolders
            | FocusedPageWaitWriters
            | PageWaitTasks
            | HyperscaleLogComponents
            | CurrentRequestWork
            | RetainedPlans
            | TaskSpace
            | QueryCompilation
            | WorkerStarvation => RecipePurpose::Investigation,
        }
    }
}
