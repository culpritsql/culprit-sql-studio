//! SQL templates selected by the installed SQL Server and Azure SQL metadata recipes.
use crate::activity::reads::IdentityDetail;
use crate::capture_recipes::GuardedRead;
use crate::database_identity::{GovernanceProjection, azure_query_detail};
use crate::local_source::{self, Detail};
use crate::query_store::reads::catalog_sql;
use crate::resources::{instance::pressure, pool, reads::sql};
use culprit_protocol::CollectionBudget;

pub(crate) mod activity;
mod catalog;
mod query_history;
pub(crate) mod snapshot;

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
    /// A read of current state: one of these owners proves itself, between two clocks and under a check of its load.
    State(&'static [Owner]),
}

/// Who a read of current state can belong to.
#[derive(Clone, Copy, Debug)]
pub enum Owner {
    AzureDatabase,
    /// A database of a server or of a managed instance.
    LocalDatabase,
    Instance,
    Pool,
    /// An elastic pool whose own counters are read, so the database that reaches it has to stay in it.
    CurrentPool,
    /// A database in an elastic pool, whose membership is the proof.
    PoolMember,
}

impl Owner {
    fn statements(self) -> Vec<String> {
        let platform = catalog_sql::edition(GovernanceProjection::Identity);
        match self {
            Self::AzureDatabase => {
                vec![platform, azure_query_detail(GovernanceProjection::Identity), sql::DATABASE.latest()]
            }
            Self::LocalDatabase => vec![
                platform,
                crate::instance::IDENTITY.to_owned(),
                crate::instance::EPOCH.to_owned(),
                local_source::query(IdentityDetail::Endpoint, Detail::Authority),
                pressure::instance_pressure_sql(),
            ],
            Self::Instance => vec![crate::instance::IDENTITY.to_owned(), crate::instance::EPOCH.to_owned()],
            Self::Pool => vec![platform, pool::pool_identity_query(), sql::POOL.latest()],
            Self::CurrentPool => vec![platform, pool::current_pool_identity_query(), sql::POOL.latest()],
            Self::PoolMember => vec![platform, pool::pool_settings_membership_query(), sql::DATABASE.latest()],
        }
    }
}

impl Admission {
    fn statements(self) -> Vec<String> {
        let detail = match self {
            Self::Endpoint(detail) | Self::EndpointOrAzure(detail) => detail,
            Self::State(owners) => {
                let mut statements = vec![crate::session::CLOCK.to_owned()];
                for statement in owners.iter().flat_map(|owner| owner.statements()) {
                    if !statements.contains(&statement) {
                        statements.push(statement);
                    }
                }
                return statements;
            }
        };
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
            Cleanup => snapshot::cleanup(),
            Operational => snapshot::operational(),
            SharedOperational => snapshot::shared_operational(),
            Blocking => activity::blocking(),
            CacheEntryMemory => snapshot::cache_entry_memory(),
            CurrentExecutionProfile => activity::execution_profile(budget),
            ReadableSecondaryRecovery => activity::recovery(),
            HyperscaleLogComponents => snapshot::log_components(),
            CurrentRequestWork => activity::current_work(),
            RetainedPlans => snapshot::retained_plans(budget)?,
            QueryCompilation => snapshot::query_compilation(),
        };
        statements.extend(body);
        Ok(statements)
    }

    fn admission(self) -> Vec<String> {
        use GuardedRead::*;
        let detail = match self {
            Declared(sql) => return sql.admission.statements(),
            Activity | Blocking | CurrentRequestWork | CurrentExecutionProfile => Detail::Activity,
            _ => Detail::Authority,
        };
        let mut statements = vec![
            crate::session::CLOCK.to_owned(),
            crate::instance::IDENTITY.to_owned(),
            crate::instance::EPOCH.to_owned(),
            pressure::instance_pressure_sql(),
            local_source::query(IdentityDetail::Endpoint, detail),
        ];
        if !matches!(self, SystemHealthDeadlocks | ReadableSecondaryRecovery) {
            statements.push(local_source::query(IdentityDetail::AzureDatabase, detail));
            let projection = if matches!(self, Operational) {
                GovernanceProjection::ConfiguredLogRates
            } else {
                GovernanceProjection::Identity
            };
            statements.extend([
                catalog_sql::edition(projection),
                azure_query_detail(projection),
                sql::DATABASE.latest(),
            ]);
        }
        statements
    }
}
