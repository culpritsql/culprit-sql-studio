//! SQL templates selected by the installed SQL Server and Azure SQL metadata recipes.
use crate::activity::reads::IdentityDetail;
use crate::capture_recipes::GuardedRead;
use crate::database_identity::{GovernanceProjection, azure_query_detail};
use crate::local_source::{self, Detail};
use culprit_protocol::CollectionBudget;

pub(crate) mod activity;
mod catalog;
mod query_history;
mod snapshot;

/// What a recipe's built-in profile sends: the proof of who owns the read, then the read itself.
pub struct DeclaredSql {
    pub admission: Admission,
    pub statements: fn(Admission, &CollectionBudget) -> culprit_model::Result<Vec<String>>,
}

/// Which servers can prove that they own the read.
#[derive(Clone, Copy)]
pub enum Admission {
    Endpoint(Detail),
    EndpointOrAzure(Detail),
}

impl Admission {
    fn statements(self) -> Vec<String> {
        let (Self::Endpoint(detail) | Self::EndpointOrAzure(detail)) = self;
        let mut statements = vec![
            crate::instance::IDENTITY.to_owned(),
            crate::instance::EPOCH.to_owned(),
            local_source::query(IdentityDetail::Endpoint, detail),
        ];
        if matches!(self, Self::EndpointOrAzure(_)) {
            statements.push(local_source::query(IdentityDetail::AzureDatabase, detail));
        }
        statements
    }
}

impl GuardedRead {
    /// Resolve static declarations using the live query builders. A failed bound
    /// calculation prevents registration of the recipe rather than admitting partial inputs.
    pub fn templates(self, budget: &CollectionBudget) -> culprit_model::Result<Vec<String>> {
        use GuardedRead::*;
        let mut statements = self.admission();
        let body = match self {
            Declared(sql) => (sql.statements)(sql.admission, budget)?,
            Activity => activity::census(),
            Catalog(read) => catalog::templates(read, budget),
            MissingIndexes => vec![
                crate::catalog::reads::missing_indexes::missing_indexes_sql(),
                crate::catalog::sql::MISSING_INDEX_QUERIES_SQL.to_owned(),
            ],
            PlanCacheSummary => vec![crate::plan_cache::reads::summary::summary_sql()],
            Replication => snapshot::replication(),
            QueryHistory => query_history::templates(),
            ResourceHistory => snapshot::resource_history(),
            PoolResourceHistory => snapshot::pool_resource_history(),
            PoolOperational => snapshot::pool_operational(),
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
        use GuardedRead::*;
        let detail = match self {
            Declared(sql) => return sql.admission.statements(),
            Activity
            | Blocking
            | CurrentRequestMemory
            | CurrentRequestWork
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
            crate::resources::instance::pressure::instance_pressure_sql(),
            local_source::query(IdentityDetail::Endpoint, detail),
        ];
        if !matches!(self, SystemHealthDeadlocks | InstanceWaitCounters | ReadableSecondaryRecovery) {
            statements.push(local_source::query(IdentityDetail::AzureDatabase, detail));
            let projection = if matches!(self, Operational) {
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
