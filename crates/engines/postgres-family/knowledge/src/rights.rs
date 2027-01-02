//! What a login needs before a server of the PostgreSQL family answers a read.
//! The names come from the documentation. No read has run yet with a login that has exactly its declared right.
use crate::server_log::connection::{LISTS_LOG, READS_LOG};
use culprit_model::error::DeclaredRight;

/// A login without this right isn't let into the database, whatever other rights it has.
pub const DATABASE_ACCESS: &[DeclaredRight] = &[DeclaredRight::everywhere("CONNECT")];
/// What other logins do and have done. Any login sees only its own sessions and statements.
pub const ALL_STATS: &[DeclaredRight] = &[DeclaredRight::everywhere("pg_read_all_stats")];
pub(crate) const EVERY_TABLE: &str = "SELECT ON ALL TABLES";
pub(crate) const EVERY_SEQUENCE: &str = "SELECT ON ALL SEQUENCES";
/// Policies for rows hide a table's statistics from a login that may read the table.
pub(crate) const PAST_POLICIES: &str = "BYPASSRLS";
/// What the tables of the database hold. The server leaves out the statistics of a table that the login can't read.
pub const TABLES: &[DeclaredRight] = &[DeclaredRight::to_every_row(EVERY_TABLE)];
/// How far sequences have counted. The server names one that the login can't read, but without its value, as if nobody
/// had used it yet.
pub const SEQUENCES: &[DeclaredRight] = &[DeclaredRight::to_every_row(EVERY_SEQUENCE)];
/// Catalogs and counters that every login may read.
pub const OPEN: &[DeclaredRight] = &[];

/// Views that show the work of other logins to a login with `pg_read_all_stats` alone.
const OF_ALL_STATS: &[&str] = &[
    "pg_shmem_allocations",
    "pg_stat_activity",
    "pg_stat_get_activity",
    "pg_stat_get_backend_start",
    "pg_stat_get_backend_xact_start",
    "pg_stat_gssapi",
    "pg_stat_progress_",
    "pg_stat_replication",
    "pg_stat_ssl",
    "pg_stat_statements",
    "pg_stat_wal_receiver",
];
const OF_TABLES: &[&str] = &["pg_stats"];
const OF_SEQUENCES: &[&str] = &["pg_get_sequence_data", "pg_sequence_last_value", "pg_sequences"];
/// The server's own function reads every file, and Culprit never asks for that right. It only takes this function in the
/// place of ours if somebody has given it to the login anyway.
const OF_THE_LOG: &[&str] = &["pg_read_binary_file", "read_log"];
const OF_LOG_FILES: &[&str] = &["pg_ls_logdir"];
const OF_ALL: &[&str] = &[
    "pg_stat_archiver",
    "pg_stat_bgwriter",
    "pg_stat_checkpointer",
    "pg_stat_database",
    "pg_stat_database_conflicts",
    "pg_stat_get_backend_dbid",
    "pg_stat_get_backend_idset",
    "pg_stat_get_backend_pid",
    "pg_stat_get_backend_subxact",
    "pg_stat_get_blocks_fetched",
    "pg_stat_get_db_stat_reset_time",
    "pg_stat_get_last_",
    "pg_stat_get_lastscan",
    "pg_stat_get_numscans",
    "pg_stat_io",
    "pg_stat_replication_slots",
    "pg_stat_slru",
    "pg_stat_statements_info",
    "pg_stat_subscription",
    "pg_stat_subscription_stats",
    "pg_stat_user_indexes",
    "pg_stat_user_tables",
    "pg_stat_wal",
];

/// What a statement needs, from the views that it reads. A view that isn't sorted yet is the error, so a new read
/// can't go without its right. A name in quotes is only looked up in a catalog.
pub fn of_statement(sql: &str) -> Result<Vec<&'static [DeclaredRight]>, String> {
    let named = |views: &[&str], name: &str| {
        views.iter().any(|view| *view == name || view.ends_with('_') && name.starts_with(view))
    };
    sql.split('\'')
        .step_by(2)
        .flat_map(|code| code.split(|letter: char| !(letter.is_ascii_alphanumeric() || letter == '_')))
        .filter(|name| {
            let sorted = [OF_ALL_STATS, OF_TABLES, OF_SEQUENCES, OF_THE_LOG, OF_LOG_FILES];
            name.starts_with("pg_stat") || sorted.iter().any(|of| named(of, name))
        })
        .map(|name| match name {
            _ if named(OF_ALL_STATS, name) => Ok(ALL_STATS),
            _ if named(OF_TABLES, name) => Ok(TABLES),
            _ if named(OF_SEQUENCES, name) => Ok(SEQUENCES),
            _ if named(OF_THE_LOG, name) => Ok(READS_LOG),
            _ if named(OF_LOG_FILES, name) => Ok(LISTS_LOG),
            _ if named(OF_ALL, name) => Ok(OPEN),
            _ => Err(name.to_owned()),
        })
        .collect()
}

#[cfg(test)]
mod tests;
