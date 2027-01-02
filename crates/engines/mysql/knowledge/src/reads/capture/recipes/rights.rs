//! What a login needs before MySQL or MariaDB answers a read.
//! Each name was tried on MySQL 5.7, 8.0 and 8.4 and on MariaDB 10.6, 10.11 and 11.8: a login without the right can't ask the
//! tables that the read needs, or sees nothing in them, and a login with this right alone can.
use culprit_model::error::DeclaredRight;

pub(crate) const MYSQL: &str = "MySQL";
pub(crate) const MARIADB: &str = "MariaDB";

/// What InnoDB and the thread pool do for every session.
pub const PROCESS: &[DeclaredRight] = &[DeclaredRight::everywhere(SEE_SESSIONS)];
pub(crate) const SEE_SESSIONS: &str = "PROCESS";
/// What the server measures itself.
pub const INSTRUMENTS: &[DeclaredRight] = &[DeclaredRight::everywhere("SELECT ON performance_schema.*")];
/// What a session runs. On MariaDB only the list of sessions has the text of what a client prepared, and without PROCESS it has
/// no session of others.
pub const RUNNING_STATEMENT: &[DeclaredRight] = &[
    DeclaredRight::on_platforms("SELECT ON performance_schema.*", &[MYSQL]),
    DeclaredRight::on_platforms("PROCESS + SELECT ON performance_schema.*", &[MARIADB])
        .shows_every_row_with(SEE_SESSIONS),
];
/// What InnoDB last counted in each table and index. It keeps that in two tables, and the names of partitions in a list of
/// its own.
pub const STORED_STATISTICS: &[DeclaredRight] =
    &[DeclaredRight::everywhere("PROCESS + SELECT ON mysql.innodb_table_stats + SELECT ON mysql.innodb_index_stats")];
/// Slow statements, where the server writes them into a table.
pub const SLOW_LOG: &[DeclaredRight] = &[DeclaredRight::everywhere("SELECT ON mysql.slow_log")];
/// Who is connected and what runs. Without a word, the server leaves out the sessions of others.
pub const EVERY_SESSION: &[DeclaredRight] =
    &[DeclaredRight::everywhere("PROCESS + SELECT ON performance_schema.*").shows_every_row_with(SEE_SESSIONS)];
pub const COUNTERS: &[DeclaredRight] = &[DeclaredRight::everywhere("PROCESS + SELECT ON performance_schema.*")];
pub const REPLICATION: &[DeclaredRight] = &[
    DeclaredRight::on_platforms("REPLICATION CLIENT", &[MYSQL]),
    DeclaredRight::on_platforms("REPLICA MONITOR", &[MARIADB]),
];
/// From here on, the server refuses nobody. It leaves out what the login may not see.
pub const EVENTS: &[DeclaredRight] = &[DeclaredRight::to_every_row("EVENT")];
pub const TABLES: &[DeclaredRight] = &[DeclaredRight::to_every_row("SELECT")];
/// Reading a table isn't enough to see its triggers.
pub const TRIGGERS: &[DeclaredRight] = &[DeclaredRight::to_every_row("TRIGGER")];
/// Nor does it show the procedures and functions beside it. MySQL 5.7 has them in the table of MariaDB.
pub const ROUTINES: &[DeclaredRight] = &[
    DeclaredRight::on_platforms(SHOW_ROUTINE, &[MYSQL]).shows_every_row_with(SHOW_ROUTINE),
    DeclaredRight::on_platforms(READ_ROUTINES, &[MARIADB]).shows_every_row_with(READ_ROUTINES),
];
/// What a delete or an update of the parent row does. MariaDB says it only to a login that may do more with the table than
/// read it. Of all these rights, this one alone changes nothing.
pub const FOREIGN_KEYS: &[DeclaredRight] = &[
    DeclaredRight::on_platforms("SELECT", &[MYSQL]).shows_every_row_with("SELECT"),
    DeclaredRight::on_platforms("SELECT + SHOW VIEW", &[MARIADB]).shows_every_row_with(SHOW_VIEW),
];
pub(crate) const SHOW_VIEW: &str = "SHOW VIEW";
pub(crate) const SHOW_ROUTINE: &str = "SHOW_ROUTINE";
pub(crate) const READ_ROUTINES: &str = "SELECT ON mysql.proc";
/// A login is let into a database as soon as it may read something there, whatever other rights it has.
pub const DATABASE_ACCESS: &[DeclaredRight] = TABLES;
/// Settings and counters that every login may read.
pub const OPEN: &[DeclaredRight] = &[];
