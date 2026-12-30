//! What a login needs before SQL Server answers a read, by the name that each platform has for it.
//!
//! On SQL Server and on Managed Instance only a right on the whole server shows who is connected and what runs. It
//! covers the same right on each database. Azure SQL Database has a right on the database for that. What belongs to the
//! whole server is there for a role on the server only: in an elastic pool, where databases share it, and on the
//! smallest service levels. Microsoft's pages are stricter than the server for some views, so a login may see more.
//!
//! The names come from the documentation. SQL Server 2022 and 2025 refused single views for the right that stands here,
//! but no whole read has run yet with a login that has exactly its declared right. On Managed Instance, on Azure SQL
//! Database and in elastic pools nothing has been tried.
use crate::platform::{PlatformCapabilities, ServiceObjective};
use culprit_model::error::DeclaredRight;

mod permission;
pub use permission::{Permission, Platform, Right, Rights, Table, View};

/// What the declarations call the server that a scan reads, the most exact name first. None if the server didn't say enough.
pub(crate) fn platforms(server: PlatformCapabilities) -> &'static [&'static str] {
    macro_rules! names {
        ($($platform:ident)*) => { const { &[$(Platform::$platform.name()),*] } };
    }
    match server.edition {
        edition if edition.is_azure_database() => match server.objective {
            Some(ServiceObjective::ElasticPool) => names!(ElasticPool Azure),
            Some(ServiceObjective::Basic) => names!(Basic Azure),
            Some(ServiceObjective::S0) => names!(S0 Azure),
            Some(ServiceObjective::S1) => names!(S1 Azure),
            Some(ServiceObjective::Single) => names!(Azure),
            None => &[],
        },
        edition if edition.is_managed_instance() => names!(ManagedInstance),
        _ => match server.major {
            Some(16..) => names!(Since2022),
            Some(_) => names!(Before2022),
            None => &[],
        },
    }
}

// Its tests go through the capture recipes.
#[cfg(test)]
mod tests;

pub(crate) const POOLED: &[Platform] = &[Platform::ElasticPool, Platform::Basic, Platform::S0, Platform::S1];

/// These rights, and what an administrator reads for each of them.
macro_rules! rights {
    ($($right:expr),* $(,)?) => {
        Rights {
            each: &[$($right),*],
            named: &[$({
                const RIGHT: Right = $right;
                const TEXT: [u8; RIGHT.length()] = RIGHT.text();
                const ON: [&str; RIGHT.on.len()] = RIGHT.platforms();
                DeclaredRight {
                    right: match std::str::from_utf8(&TEXT) {
                        Ok(text) => text,
                        Err(_) => panic!("the name of a right is a text"),
                    },
                    on: &ON,
                    every_row: match RIGHT.every_row {
                        Some(right) => Some(right.name()),
                        None => None,
                    },
                }
            }),*],
        }
    };
}

// The right to see the state of a server on each platform. A read adds what it needs beside it.
const SINCE_2022: Right = Right::on(Permission::Server(View::PerformanceState), &[Platform::Since2022]);
const BEFORE_2022: Right = Right::on(Permission::Server(View::State), &[Platform::Before2022]);
const OLDER_OR_MANAGED: Right =
    Right::on(Permission::Server(View::State), &[Platform::Before2022, Platform::ManagedInstance]);
const AZURE: Right = Right::on(Permission::Database(View::State), &[Platform::Azure]);
const IN_A_POOL: Right = Right::on(Permission::Role(View::State), POOLED);
const PERFORMANCE_IN_A_POOL: Right = Right::on(Permission::Role(View::PerformanceState), POOLED);

/// Whether the login has a right on the database that it is connected to: 1, 0, or NULL if the server doesn't know the right.
/// `HAS_PERMS_BY_NAME` splits a name at its dots. Given a bare `DB_NAME()` in a database called `Shop.Orders`, it looks for
/// something else and says 0 for a right that the login has. `$right` is SQL.
macro_rules! database_right {
    ($right:literal) => {
        concat!("HAS_PERMS_BY_NAME(QUOTENAME(DB_NAME()),'DATABASE',", $right, ")")
    };
}
pub(crate) use database_right;
pub(crate) const HAS_DEFINITION: &str = database_right!("'VIEW DEFINITION'");
pub(crate) const HAS_DATABASE_STATE: &str = database_right!("'VIEW DATABASE STATE'");
pub(crate) const HAS_DATABASE_PERFORMANCE_STATE: &str = database_right!("'VIEW DATABASE PERFORMANCE STATE'");
pub(crate) const HAS_SHOWPLAN: &str = database_right!("'SHOWPLAN'");

/// What every login may read. Nobody can say what one lacks that the server refuses it.
pub const OPEN: Rights = rights![];
const DEFINED: Permission = Permission::Database(View::Definition);
const DEFINED_ON_THE_SERVER: Permission = Permission::Server(View::Definition);
/// Without this one the catalog leaves out the objects that the login may not see, and says nothing.
pub const EVERY_OBJECT: &str = DEFINED.name();
/// Objects and columns of the database.
pub const DEFINITION: Rights = rights![Right::everywhere(DEFINED).to_every_row(DEFINED)];
/// The same for a part of an answer that only Azure SQL Database gives.
pub const DEFINITION_ON_AZURE: Rights = rights![Right::on(DEFINED, &[Platform::Azure])];
/// The same for what belongs to the server and not to one database.
pub const EVERY_OBJECT_OF_THE_SERVER: &str = DEFINED_ON_THE_SERVER.name();
/// The audits of the server and their specifications. Azure SQL Database keeps its setting outside the database.
pub const AUDITS: Rights =
    rights![Right::on(DEFINED_ON_THE_SERVER, &[Platform::Since2022, Platform::Before2022, Platform::ManagedInstance])];
/// The names and the settings of an availability group and its replicas. Without this right only their state is there.
/// Microsoft's pages describe SQL Server, and a managed instance has the same views.
pub const AVAILABILITY_NAMES: Rights = AUDITS;
/// The limits that a workload group has for tempdb. Only SQL Server 2025 has them.
pub const WORKLOAD_GROUP_LIMITS: Rights = rights![Right::on(DEFINED_ON_THE_SERVER, &[Platform::Since2022])];
/// What tempdb says about its log and about its metadata in memory. Every start makes tempdb anew, and a right that somebody
/// gave in it is gone then. So it's the one for all databases.
pub const TEMPDB_DEFINITION: Rights = rights![Right::everywhere(DEFINED_ON_THE_SERVER)];
pub const TEMPDB_DEFINITION_ON_SQL_SERVER: Rights =
    rights![Right::on(DEFINED_ON_THE_SERVER, &[Platform::Since2022, Platform::Before2022])];
pub const TEMPDB_DEFINITION_ON_A_MANAGED_INSTANCE: Rights =
    rights![Right::on(DEFINED_ON_THE_SERVER, &[Platform::ManagedInstance])];
/// A login without this right isn't let into the database, whatever other rights it has.
pub const DATABASE_ACCESS: Rights = rights![Right::everywhere(Permission::Connect)];
/// Sessions, requests and their locks, and what one database has used.
pub const STATE: Rights = rights![SINCE_2022, OLDER_OR_MANAGED, AZURE];

const OF_ONE_DATABASE_SINCE_2022: Right =
    Right::on(Permission::Database(View::PerformanceState), &[Platform::Since2022]);
const OF_ONE_DATABASE: Right =
    Right::on(Permission::Database(View::State), &[Platform::Before2022, Platform::ManagedInstance, Platform::Azure]);
/// What the views of one database say about it alone: its tables, its indexes and its Query Store. Here a right on the
/// database is enough on every platform.
pub const DATABASE_STATE: Rights = rights![OF_ONE_DATABASE_SINCE_2022, OF_ONE_DATABASE];
/// What the server measures about each object, beside its name from the catalog.
pub const OBJECT_STATE: Rights =
    rights![OF_ONE_DATABASE_SINCE_2022.to_every_row(DEFINED), OF_ONE_DATABASE.to_every_row(DEFINED)];
/// Query Store with its hours, its statement texts and its plans.
pub const QUERY_STORE: Rights = STATE;
/// Workers, tasks and the plan cache.
pub const SERVER_STATE: Rights = rights![SINCE_2022, OLDER_OR_MANAGED, AZURE, IN_A_POOL];
/// What the sessions do now that an earlier poll saw. Such a question is about one run of the server, and a pool doesn't say
/// without the role when that began.
pub const ONE_RUN: Rights = SERVER_STATE;
/// What the whole server keeps about objects, beside their names.
pub const SERVER_STATE_OF_OBJECTS: Rights = rights![
    SINCE_2022.to_every_row(DEFINED),
    OLDER_OR_MANAGED.to_every_row(DEFINED),
    AZURE.to_every_row(DEFINED),
    IN_A_POOL.to_every_row(DEFINED),
];
/// Objects and columns whose definition the login may see. Without that right the catalog leaves them out. Before a read
/// of the catalog starts, it identifies the server and checks how busy it is, and the state views answer both.
pub const STATE_AND_DEFINITION: Rights =
    rights![SINCE_2022.and(&[DEFINED]), OLDER_OR_MANAGED.and(&[DEFINED]), AZURE.and(&[DEFINED])];

/// What the whole server keeps about objects, in a capture of its own. It looks first whether the login may see them.
pub const SERVER_STATE_AND_DEFINITION: Rights = rights![
    SINCE_2022.and(&[DEFINED]),
    OLDER_OR_MANAGED.and(&[DEFINED]),
    AZURE.and(&[DEFINED]),
    IN_A_POOL.and(&[DEFINED]),
];

/// How often each index was used. A database in a pool, or in one of the smallest tiers, shows it only with a right on the
/// whole server. Every other one shows it with what a read of the indexes needs anyway.
pub const INDEX_USE: Rights = rights![IN_A_POOL];

/// What a read of one database misses in a pool, where the state of the server is for a role on the server only.
pub const SERVER_STATE_IN_A_POOL: Rights = rights![IN_A_POOL];
/// The transactions of the sessions that a login may see. Only a pool keeps them from a login that sees the sessions.
pub const TRANSACTIONS: Rights = SERVER_STATE_IN_A_POOL;

/// The row versions that the database keeps for itself. In a pool either role does, because the second one contains the
/// first. Microsoft's list of the roles on Azure SQL Database has only the second one.
pub const PERSISTENT_VERSIONS: Rights = rights![SINCE_2022, OLDER_OR_MANAGED, AZURE, PERFORMANCE_IN_A_POOL, IN_A_POOL];
pub const PERSISTENT_VERSIONS_IN_A_POOL: Rights = rights![PERFORMANCE_IN_A_POOL, IN_A_POOL];

/// When the server of a database started. In a pool, or in one of the smallest tiers, it shows that only with a right on the
/// whole server. Every other database shows it with what a read needs anyway.
pub const SERVER_START: Rights = rights![IN_A_POOL];

/// The tasks of the requests that a login may see. Only a pool keeps them from a login that sees the requests.
pub const TASKS: Rights = rights![IN_A_POOL];

/// The finished runs of a plan. Only a pool keeps them from a login that sees the plan.
pub const FINISHED_RUNS: Rights = rights![IN_A_POOL];

/// What a page in memory belongs to. Microsoft's page for `sys.dm_db_page_info` names a right on the database everywhere,
/// but SQL Server 2019 and 2022 refuse that one, even for a page of the login's own database.
pub const PAGE_OWNER: Rights = rights![
    SINCE_2022,
    BEFORE_2022,
    Right::on(Permission::Database(View::State), &[Platform::ManagedInstance, Platform::Azure]),
];

/// A read of a server that Azure SQL Database doesn't have.
pub const INSTANCE_STATE: Rights = rights![SINCE_2022, OLDER_OR_MANAGED];
pub const BOXED_STATE: Rights = rights![SINCE_2022, BEFORE_2022];
/// The counters go by the name of the database, and only a login that sees every name knows that it's the only one. Every
/// login does, unless somebody took this right from `public`.
pub const COUNTERS_BY_NAME: Rights =
    rights![SINCE_2022.and(&[Permission::DatabaseNames]), BEFORE_2022.and(&[Permission::DatabaseNames])];
pub const MANAGED_INSTANCE_STATE: Rights = rights![Right::everywhere(Permission::Server(View::State))];

/// A read that only Azure SQL Database has.
pub const AZURE_STATE: Rights = rights![Right::everywhere(Permission::Database(View::State))];
pub const AZURE_SERVER_STATE: Rights = rights![AZURE, IN_A_POOL];
/// What an elastic pool has used, for all of its databases together.
pub const POOL_STATE: Rights = rights![Right::everywhere(Permission::Role(View::State))];

pub const MEMORY_FAILURES: Rights = rights![
    Right::on(Permission::Server(View::PerformanceState), &[Platform::ManagedInstance]),
    Right::on(Permission::Database(View::PerformanceState), &[Platform::Azure]),
    PERFORMANCE_IN_A_POOL,
];

const OF_SUSPECT_PAGES: &[Permission] = &[Permission::Rows(Table::SuspectPages)];
pub const SUSPECT_PAGES: Rights = rights![SINCE_2022.and(OF_SUSPECT_PAGES), BEFORE_2022.and(OF_SUSPECT_PAGES)];
const OF_BACKUPS: &[Permission] = &[Permission::Rows(Table::Backups)];
/// Azure SQL Database lists the backups of a database in a view of its own.
pub const BACKUP_HISTORY: Rights =
    rights![SINCE_2022.and(OF_BACKUPS), OLDER_OR_MANAGED.and(OF_BACKUPS), AZURE, IN_A_POOL];
const SERVICES: Right = Right::on(Permission::Server(View::SecurityState), &[Platform::Since2022]);
/// Whether the service that runs the jobs is there, and since when. It's a right of its own since SQL Server 2022.
pub const SERVER_SERVICES: Rights = rights![SERVICES, OLDER_OR_MANAGED];
pub const SERVICES_SINCE_2022: Rights = rights![SERVICES];
const OF_JOBS: &[Permission] = &[
    Permission::Rows(Table::Jobs),
    Permission::Rows(Table::JobSteps),
    Permission::Rows(Table::JobHistory),
    Permission::Rows(Table::JobActivity),
    Permission::Rows(Table::AgentSessions),
];
/// Who may select from these tables sees the jobs of everybody. The roles of Agent, such as `SQLAgentReaderRole`, open only
/// its procedures and `sysjobs_view`. Azure SQL Database has no jobs of its own. The read says so for the one database that
/// it has identified.
pub const AGENT_JOBS: Rights = rights![SINCE_2022.and(OF_JOBS), OLDER_OR_MANAGED.and(OF_JOBS), AZURE];
