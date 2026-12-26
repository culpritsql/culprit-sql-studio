//! What a login needs before MySQL or MariaDB answers a read.
//! The names come from the documentation. No read has run yet with a login that has exactly its declared right.
use culprit_model::error::DeclaredRight;

pub(crate) const MYSQL: &str = "MySQL";
pub(crate) const MARIADB: &str = "MariaDB";

/// What InnoDB and the thread pool do for every session.
pub const PROCESS: &[DeclaredRight] = &[DeclaredRight::everywhere("PROCESS")];
/// What the server measures itself.
pub const INSTRUMENTS: &[DeclaredRight] = &[DeclaredRight::everywhere("SELECT ON performance_schema.*")];
/// Slow statements, where the server writes them into a table.
pub const SLOW_LOG: &[DeclaredRight] = &[DeclaredRight::everywhere("SELECT ON mysql.slow_log")];
/// Who is connected and what runs. Any login sees only its own sessions.
pub const EVERY_SESSION: &[DeclaredRight] = &[DeclaredRight::everywhere("PROCESS + SELECT ON performance_schema.*")];
pub const COUNTERS: &[DeclaredRight] = EVERY_SESSION;
pub const REPLICATION: &[DeclaredRight] = &[
    DeclaredRight { right: "REPLICATION CLIENT", on: &[MYSQL] },
    DeclaredRight { right: "REPLICA MONITOR", on: &[MARIADB] },
];
pub const EVENTS: &[DeclaredRight] = &[DeclaredRight::everywhere("EVENT")];
/// The objects of the database. The server leaves out those that the login may not use.
pub const TABLES: &[DeclaredRight] = &[DeclaredRight::everywhere("SELECT")];
/// A login is let into a database as soon as it may read something there, whatever other rights it has.
pub const DATABASE_ACCESS: &[DeclaredRight] = TABLES;
/// Settings and counters that every login may read.
pub const OPEN: &[DeclaredRight] = &[];
