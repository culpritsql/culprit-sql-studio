//! What a login needs before MySQL or MariaDB answers a read.
//! Each name was tried on MySQL 5.7, 8.0 and 8.4 and on MariaDB 10.6, 10.11 and 11.8: a login without the right can't ask the
//! tables that the read needs, or sees nothing in them, and a login with this right alone can.
use culprit_model::error::DeclaredRight;

pub(crate) const MYSQL: &str = "MySQL";
pub(crate) const MARIADB: &str = "MariaDB";

/// What InnoDB and the thread pool do for every session.
pub const PROCESS: &[DeclaredRight] = &[DeclaredRight::everywhere("PROCESS")];
/// What the server measures itself.
pub const INSTRUMENTS: &[DeclaredRight] = &[DeclaredRight::everywhere("SELECT ON performance_schema.*")];
/// What InnoDB last counted in each table and index. It keeps that in two tables, and the names of partitions in a list of
/// its own.
pub const STORED_STATISTICS: &[DeclaredRight] =
    &[DeclaredRight::everywhere("PROCESS + SELECT ON mysql.innodb_table_stats + SELECT ON mysql.innodb_index_stats")];
/// Slow statements, where the server writes them into a table.
pub const SLOW_LOG: &[DeclaredRight] = &[DeclaredRight::everywhere("SELECT ON mysql.slow_log")];
/// Who is connected and what runs. Any login sees only its own sessions.
pub const EVERY_SESSION: &[DeclaredRight] = &[DeclaredRight::everywhere("PROCESS + SELECT ON performance_schema.*")];
pub const COUNTERS: &[DeclaredRight] = EVERY_SESSION;
pub const REPLICATION: &[DeclaredRight] = &[
    DeclaredRight::on_platforms("REPLICATION CLIENT", &[MYSQL]),
    DeclaredRight::on_platforms("REPLICA MONITOR", &[MARIADB]),
];
pub const EVENTS: &[DeclaredRight] = &[DeclaredRight::everywhere("EVENT")];
/// The objects of the database. The server leaves out those that the login may not use.
pub const TABLES: &[DeclaredRight] = &[DeclaredRight::everywhere("SELECT")];
/// Reading a table isn't enough to see its triggers.
pub const TRIGGERS: &[DeclaredRight] = &[DeclaredRight::everywhere("TRIGGER")];
/// A login is let into a database as soon as it may read something there, whatever other rights it has.
pub const DATABASE_ACCESS: &[DeclaredRight] = TABLES;
/// Settings and counters that every login may read.
pub const OPEN: &[DeclaredRight] = &[];
