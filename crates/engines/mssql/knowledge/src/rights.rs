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

/// What the declarations call the server that a scan reads, the most exact name first. None if the server didn't say enough.
pub(crate) fn platforms(server: PlatformCapabilities) -> &'static [&'static str] {
    match server.edition {
        edition if edition.is_azure_database() => match server.objective {
            Some(ServiceObjective::ElasticPool) => &[ELASTIC_POOL, AZURE],
            Some(ServiceObjective::Basic) => &[BASIC, AZURE],
            Some(ServiceObjective::S0) => &[S0, AZURE],
            Some(ServiceObjective::S1) => &[S1, AZURE],
            Some(ServiceObjective::Single) => &[AZURE],
            None => &[],
        },
        edition if edition.is_managed_instance() => &[MANAGED_INSTANCE],
        _ => match server.major {
            Some(16..) => &[SINCE_2022],
            Some(_) => &[BEFORE_2022],
            None => &[],
        },
    }
}

// Its tests go through the capture recipes.
#[cfg(test)]
mod tests;

pub const SINCE_2022: &str = "SQL Server 2022+";
pub const BEFORE_2022: &str = "SQL Server 2012-2019";
pub const MANAGED_INSTANCE: &str = "Azure SQL Managed Instance";
pub const AZURE: &str = "Azure SQL Database";
pub const ELASTIC_POOL: &str = "Azure SQL elastic pool";
const BASIC: &str = "Basic";
const S0: &str = "S0";
const S1: &str = "S1";
pub(crate) const POOLED: &[&str] = &[ELASTIC_POOL, BASIC, S0, S1];

/// The right to see the state of a server on each of these platforms, with what the read needs beside it.
macro_rules! rights {
    ($([$($platform:ident)+] $beside:literal),+) => { &[$($(rights!(@ $platform $beside)),+),+] };
    (@ boxed_2022 $beside:literal) => {
        DeclaredRight::on_platforms(concat!("VIEW SERVER PERFORMANCE STATE", $beside), &[SINCE_2022])
    };
    (@ boxed_older $beside:literal) => {
        DeclaredRight::on_platforms(concat!("VIEW SERVER STATE", $beside), &[BEFORE_2022])
    };
    (@ older_or_managed $beside:literal) => {
        DeclaredRight::on_platforms(concat!("VIEW SERVER STATE", $beside), &[BEFORE_2022, MANAGED_INSTANCE])
    };
    (@ azure $beside:literal) => {
        DeclaredRight::on_platforms(concat!("VIEW DATABASE STATE", $beside), &[AZURE])
    };
    (@ pooled $beside:literal) => {
        DeclaredRight::on_platforms(concat!("##MS_ServerStateReader##", $beside), POOLED)
    };
    (@ pooled_performance $beside:literal) => {
        DeclaredRight::on_platforms(concat!("##MS_ServerPerformanceStateReader##", $beside), POOLED)
    };
}

const fn of_objects<const N: usize>(state: &[DeclaredRight]) -> [DeclaredRight; N] {
    let mut rights = [state[0]; N];
    let mut at = 0;
    while at < N {
        rights[at] = state[at].shows_every_row_with(EVERY_OBJECT);
        at += 1;
    }
    rights
}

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
pub const OPEN: &[DeclaredRight] = &[];
/// Without this one the catalog leaves out the objects that the login may not see, and says nothing.
pub const EVERY_OBJECT: &str = "VIEW DEFINITION";
/// Objects and columns of the database.
pub const DEFINITION: &[DeclaredRight] = &[DeclaredRight::to_every_row(EVERY_OBJECT)];
/// The same for what belongs to the server and not to one database.
pub const EVERY_OBJECT_OF_THE_SERVER: &str = "VIEW ANY DEFINITION";
/// The audits of the server and their specifications. Azure SQL Database keeps its setting outside the database.
pub const AUDITS: &[DeclaredRight] =
    &[DeclaredRight::on_platforms(EVERY_OBJECT_OF_THE_SERVER, &[SINCE_2022, BEFORE_2022, MANAGED_INSTANCE])];
/// The names and the settings of an availability group and its replicas. Without this right only their state is there.
/// Microsoft's pages describe SQL Server, and a managed instance has the same views.
pub const AVAILABILITY_NAMES: &[DeclaredRight] = AUDITS;
/// The limits that a workload group has for tempdb. Only SQL Server 2025 has them.
pub const WORKLOAD_GROUP_LIMITS: &[DeclaredRight] =
    &[DeclaredRight::on_platforms(EVERY_OBJECT_OF_THE_SERVER, &[SINCE_2022])];
/// What tempdb says about its log and about its metadata in memory. Every start makes tempdb anew, and a right that somebody
/// gave in it is gone then. So it's the one for all databases.
pub const TEMPDB_DEFINITION: &[DeclaredRight] = &[DeclaredRight::everywhere(EVERY_OBJECT_OF_THE_SERVER)];
/// A login without this right isn't let into the database, whatever other rights it has.
pub const DATABASE_ACCESS: &[DeclaredRight] = &[DeclaredRight::everywhere("CONNECT")];
/// Sessions, requests and their locks, and what one database has used.
pub const STATE: &[DeclaredRight] = rights!([boxed_2022 older_or_managed azure] "");
/// What the views of one database say about it alone: its tables, its indexes and its Query Store. Here a right on the
/// database is enough on every platform.
pub const DATABASE_STATE: &[DeclaredRight] = &[
    DeclaredRight::on_platforms("VIEW DATABASE PERFORMANCE STATE", &[SINCE_2022]),
    DeclaredRight::on_platforms("VIEW DATABASE STATE", &[BEFORE_2022, MANAGED_INSTANCE, AZURE]),
];
/// What the server measures about each object, beside its name from the catalog.
pub const OBJECT_STATE: &[DeclaredRight] = &of_objects::<{ DATABASE_STATE.len() }>(DATABASE_STATE);
/// Query Store with its hours, its statement texts and its plans.
pub const QUERY_STORE: &[DeclaredRight] = STATE;
/// Workers, tasks and the plan cache.
pub const SERVER_STATE: &[DeclaredRight] = rights!([boxed_2022 older_or_managed azure pooled] "");
/// What the whole server keeps about objects, beside their names.
pub const SERVER_STATE_OF_OBJECTS: &[DeclaredRight] = &of_objects::<{ SERVER_STATE.len() }>(SERVER_STATE);
/// Objects and columns whose definition the login may see. Without that right the catalog leaves them out. Before a read
/// of the catalog starts, it identifies the server and checks how busy it is, and the state views answer both.
pub const STATE_AND_DEFINITION: &[DeclaredRight] = rights!([boxed_2022 older_or_managed azure] " + VIEW DEFINITION");

/// What the whole server keeps about objects, in a capture of its own. It looks first whether the login may see them.
pub const SERVER_STATE_AND_DEFINITION: &[DeclaredRight] =
    rights!([boxed_2022 older_or_managed azure pooled] " + VIEW DEFINITION");

/// How often each index was used. A database in a pool, or in one of the smallest tiers, shows it only with a right on the
/// whole server. Every other one shows it with what a read of the indexes needs anyway.
pub const INDEX_USE: &[DeclaredRight] = rights!([pooled] "");

/// What a read of one database misses in a pool, where the state of the server is for a role on the server only.
pub const SERVER_STATE_IN_A_POOL: &[DeclaredRight] = rights!([pooled] "");
/// The transactions of the sessions that a login may see. Only a pool keeps them from a login that sees the sessions.
pub const TRANSACTIONS: &[DeclaredRight] = SERVER_STATE_IN_A_POOL;

/// The row versions that the database keeps for itself. In a pool either role does, because the second one contains the
/// first. Microsoft's list of the roles on Azure SQL Database has only the second one.
pub const PERSISTENT_VERSIONS: &[DeclaredRight] =
    rights!([boxed_2022 older_or_managed azure pooled_performance pooled] "");
pub const PERSISTENT_VERSIONS_IN_A_POOL: &[DeclaredRight] = rights!([pooled_performance pooled] "");

/// When the server of a database started. In a pool, or in one of the smallest tiers, it shows that only with a right on the
/// whole server. Every other database shows it with what a read needs anyway.
pub const SERVER_START: &[DeclaredRight] = rights!([pooled] "");

/// The tasks of the requests that a login may see. Only a pool keeps them from a login that sees the requests.
pub const TASKS: &[DeclaredRight] = rights!([pooled] "");

/// What a page in memory belongs to. Microsoft's page for `sys.dm_db_page_info` names a right on the database everywhere,
/// but SQL Server 2019 and 2022 refuse that one, even for a page of the login's own database.
pub const PAGE_OWNER: &[DeclaredRight] = &[
    DeclaredRight::on_platforms("VIEW SERVER PERFORMANCE STATE", &[SINCE_2022]),
    DeclaredRight::on_platforms("VIEW SERVER STATE", &[BEFORE_2022]),
    DeclaredRight::on_platforms("VIEW DATABASE STATE", &[MANAGED_INSTANCE, AZURE]),
];

/// A read of a server that Azure SQL Database doesn't have.
pub const INSTANCE_STATE: &[DeclaredRight] = rights!([boxed_2022 older_or_managed] "");
pub const BOXED_STATE: &[DeclaredRight] = rights!([boxed_2022 boxed_older] "");
/// The counters go by the name of the database, and only a login that sees every name knows that it's the only one. Every
/// login does, unless somebody took this right from `public`.
pub const COUNTERS_BY_NAME: &[DeclaredRight] = rights!([boxed_2022 boxed_older] " + VIEW ANY DATABASE");
pub const MANAGED_INSTANCE_STATE: &[DeclaredRight] = &[DeclaredRight::everywhere("VIEW SERVER STATE")];

/// A read that only Azure SQL Database has.
pub const AZURE_STATE: &[DeclaredRight] = &[DeclaredRight::everywhere("VIEW DATABASE STATE")];
pub const AZURE_SERVER_STATE: &[DeclaredRight] = rights!([azure pooled] "");
/// What an elastic pool has used, for all of its databases together.
pub const POOL_STATE: &[DeclaredRight] = &[DeclaredRight::everywhere("##MS_ServerStateReader##")];

pub const MEMORY_FAILURES: &[DeclaredRight] = &[
    DeclaredRight::on_platforms("VIEW SERVER PERFORMANCE STATE", &[MANAGED_INSTANCE]),
    DeclaredRight::on_platforms("VIEW DATABASE PERFORMANCE STATE", &[AZURE]),
    DeclaredRight::on_platforms("##MS_ServerPerformanceStateReader##", POOLED),
];

pub const SUSPECT_PAGES: &[DeclaredRight] = rights!([boxed_2022 boxed_older] " + SELECT ON msdb.dbo.suspect_pages");
/// Azure SQL Database lists the backups of a database in a view of its own.
pub const BACKUP_HISTORY: &[DeclaredRight] =
    rights!([boxed_2022 older_or_managed] " + SELECT ON msdb.dbo.backupset", [azure] "");
/// Whether the service that runs the jobs is there, and since when. It's a right of its own since SQL Server 2022.
pub const SERVER_SERVICES: &[DeclaredRight] =
    &[SERVICES_SINCE_2022[0], DeclaredRight::on_platforms("VIEW SERVER STATE", &[BEFORE_2022, MANAGED_INSTANCE])];
pub const SERVICES_SINCE_2022: &[DeclaredRight] =
    &[DeclaredRight::on_platforms("VIEW SERVER SECURITY STATE", &[SINCE_2022])];
/// Who may select from these tables sees the jobs of everybody. The roles of Agent, such as `SQLAgentReaderRole`, open only
/// its procedures and `sysjobs_view`. Azure SQL Database has no jobs of its own. The read says so for the one database that
/// it has identified.
pub const AGENT_JOBS: &[DeclaredRight] = rights!(
    [boxed_2022 older_or_managed]
        " + SELECT ON msdb.dbo.sysjobs + sysjobsteps + sysjobhistory + sysjobactivity + syssessions",
    [azure] ""
);
