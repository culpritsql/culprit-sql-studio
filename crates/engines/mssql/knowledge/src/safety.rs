//! SQL templates selected by the installed SQL Server and Azure SQL metadata recipes.
use culprit_protocol::{CollectionBudget, RecipePurpose};

mod activity;
mod snapshot;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardedRead {
    Activity,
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

    /// Resolve static declarations using the live query builders. A failed bound
    /// calculation prevents registration of the recipe rather than admitting partial inputs.
    pub fn templates(self, budget: &CollectionBudget) -> culprit_model::Result<Vec<String>> {
        use GuardedRead::*;
        let mut statements = self.admission();
        let body = match self {
            Activity => activity::census(),
            DeadlockHistory => snapshot::deadlock_history(),
            SystemHealthDeadlocks => snapshot::system_health(),
            Settings => snapshot::settings(),
            Cleanup => snapshot::cleanup(),
            Operational => snapshot::operational(),
            SharedOperational => snapshot::shared_operational(),
            MemoryFailures => snapshot::memory_failures(),
            WaitCounters => snapshot::wait_counters(),
            InstanceWaitCounters => snapshot::instance_wait_counters(),
            Blocking => activity::blocking(),
            CacheEntryMemory => snapshot::cache_entry_memory(),
            CurrentExecutionProfile => activity::execution_profile(budget),
            ReadableSecondaryRecovery => activity::recovery(),
            FocusedCompilerAdmission | FocusedSharedCompilerAdmission => activity::compiler(),
            FocusedRequestMemory | CurrentRequestMemory => activity::request_memory(),
            FocusedPageWait => {
                let mut statements = activity::focused_pages();
                statements.extend(activity::page_headers());
                statements
            }
            FocusedSharedTempDbPageWait => {
                let mut statements = activity::focused_pages();
                statements.extend(activity::shared_headers());
                statements
            }
            FocusedPageTaskHolders => activity::page_holders(),
            FocusedPageWaitWriters => activity::page_writers(),
            PageWaitTasks => activity::waiting_tasks(),
            HyperscaleLogComponents => snapshot::log_components(),
            CurrentRequestWork => activity::current_work(),
            RetainedPlans => snapshot::retained_plans(budget)?,
            TaskSpace => activity::task_space(),
            QueryCompilation => snapshot::query_compilation(),
            WorkerStarvation => activity::worker_starvation(),
        };
        statements.extend(body);
        Ok(statements)
    }

    fn admission(self) -> Vec<String> {
        use crate::activity::reads::IdentityDetail;
        use crate::database_identity::{GovernanceProjection, azure_query_detail};
        use crate::local_source::{self, Detail};
        use GuardedRead::*;
        let detail = match self {
            Activity
            | Blocking
            | CurrentRequestMemory
            | CurrentRequestWork
            | FocusedCompilerAdmission
            | FocusedSharedCompilerAdmission
            | FocusedRequestMemory
            | CurrentExecutionProfile
            | WorkerStarvation => Detail::Activity,
            FocusedPageWait
            | FocusedSharedTempDbPageWait
            | FocusedPageTaskHolders
            | FocusedPageWaitWriters
            | PageWaitTasks => Detail::PageLookup,
            TaskSpace => Detail::TaskSpace,
            _ => Detail::Authority,
        };
        let mut statements = vec![
            crate::session::CLOCK.to_owned(),
            crate::instance::IDENTITY.to_owned(),
            crate::instance::EPOCH.to_owned(),
            local_source::query(IdentityDetail::Endpoint, detail),
        ];
        if !matches!(
            self,
            SystemHealthDeadlocks | InstanceWaitCounters | FocusedSharedCompilerAdmission | ReadableSecondaryRecovery
        ) {
            statements.push(local_source::query(IdentityDetail::AzureDatabase, detail));
            let projection = if self == Operational {
                GovernanceProjection::ConfiguredLogRates
            } else {
                GovernanceProjection::Identity
            };
            statements.extend([
                crate::query_store::reads::catalog_sql::edition(projection),
                azure_query_detail(projection),
                crate::resources::reads::sql::DATABASE.latest(),
            ]);
        }
        statements
    }
}
