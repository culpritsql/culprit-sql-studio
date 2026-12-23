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
    /// An endpoint that has to be an Azure SQL Database.
    Azure(Detail),
    /// A read of current state: one of these owners proves itself, mostly between two clocks and under a check of its
    /// load.
    State(&'static [Owner]),
}

/// Who a read of current state can belong to.
#[derive(Clone, Copy, Debug)]
pub enum Owner {
    /// The database of an Azure server, whose own events or absence of jobs is all that is read.
    AzureIdentity,
    /// An instance whose read proves its own times.
    InstanceEpoch,
    AzureDatabase,
    /// A database of a server or of a managed instance.
    LocalDatabase,
    /// Either database, when the platform and the identity also answer for the configured log rates.
    AzureDatabaseAndLogRates,
    LocalDatabaseAndLogRates,
    Instance,
    Pool,
    /// An elastic pool whose own counters are read, so the database that reaches it has to stay in it.
    CurrentPool,
    /// An elastic pool with the process that serves it and every database in it. The proof has its own time.
    PoolProcess,
    /// A database in an elastic pool, whose membership is the proof.
    PoolMember,
}

impl Owner {
    fn statements(self) -> Vec<String> {
        let platform = catalog_sql::edition(GovernanceProjection::Identity);
        let log_rates = || catalog_sql::edition(GovernanceProjection::ConfiguredLogRates);
        let mut statements = match self {
            Self::AzureDatabase => {
                vec![platform, azure_query_detail(GovernanceProjection::Identity), sql::DATABASE.latest()]
            }
            // A server that has no such column is asked for its identity alone.
            Self::AzureDatabaseAndLogRates => vec![
                log_rates(),
                azure_query_detail(GovernanceProjection::Identity),
                azure_query_detail(GovernanceProjection::ConfiguredLogRates),
                sql::DATABASE.latest(),
            ],
            Self::LocalDatabase | Self::LocalDatabaseAndLogRates => vec![
                if matches!(self, Self::LocalDatabase) { platform } else { log_rates() },
                crate::instance::IDENTITY.to_owned(),
                crate::instance::EPOCH.to_owned(),
                local_source::query(IdentityDetail::Endpoint, Detail::Authority),
                pressure::instance_pressure_sql(),
            ],
            Self::Instance => vec![crate::instance::IDENTITY.to_owned(), crate::instance::EPOCH.to_owned()],
            Self::InstanceEpoch => {
                return vec![crate::instance::IDENTITY.to_owned(), crate::instance::EPOCH.to_owned()];
            }
            Self::AzureIdentity => return vec![azure_query_detail(GovernanceProjection::Identity)],
            Self::Pool => vec![platform, pool::pool_identity_query(), sql::POOL.latest()],
            Self::CurrentPool => vec![platform, pool::current_pool_identity_query(), sql::POOL.latest()],
            Self::PoolProcess => {
                return vec![
                    platform,
                    pool::current_pool_identity_query(),
                    local_source::process::azure_query(),
                    crate::resources::reads::history::pool::native::MEMBERS.to_owned(),
                    sql::POOL.latest(),
                ];
            }
            Self::PoolMember => vec![platform, pool::pool_settings_membership_query(), sql::DATABASE.latest()],
        };
        statements.push(crate::session::CLOCK.to_owned());
        statements
    }
}

impl Admission {
    fn statements(self) -> Vec<String> {
        let detail = match self {
            Self::Endpoint(detail) | Self::EndpointOrAzure(detail) => detail,
            Self::Azure(detail) => {
                return vec![
                    crate::instance::IDENTITY.to_owned(),
                    local_source::query(IdentityDetail::AzureDatabase, detail),
                ];
            }
            Self::State(owners) => {
                let mut statements = Vec::new();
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
            QueryHistory => query_history::templates(),
            ResourceHistory => snapshot::resource_history(),
            PoolResourceHistory => snapshot::pool_resource_history(),
            DeadlockHistory => snapshot::deadlock_history(),
            SystemHealthDeadlocks => snapshot::system_health(),
            Blocking => activity::blocking(),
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
            statements.extend([
                catalog_sql::edition(GovernanceProjection::Identity),
                azure_query_detail(GovernanceProjection::Identity),
                sql::DATABASE.latest(),
            ]);
        }
        statements
    }
}
