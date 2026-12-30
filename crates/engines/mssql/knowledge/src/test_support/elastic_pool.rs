//! What a database in an elastic pool refuses to a login that has rights on this database only.
use crate::activity::reads::visibility::{MISSING_RIGHT_ERRORS, SERVER_STATE};
use crate::rights::{Permission, View};

/// The role on the server that shows what the server does.
const STATE_READER: Permission = Permission::Role(View::State);
/// This one shows less, and the first one contains it.
const PERFORMANCE_READER: Permission = Permission::Role(View::PerformanceState);
/// The views whose page asks for [`STATE_READER`] in a pool. Read in December 2026 at
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-views/system-dynamic-management-views
/// The pages are stricter than some servers. A login with rights on its database alone also saw the start of the server in a
/// real pool.
const FOR_STATE_READERS: &[&str] = &[
    "sys.dm_database_backups",
    "sys.dm_db_index_usage_stats",
    "sys.dm_db_log_space_usage",
    "sys.dm_db_missing_index_details",
    "sys.dm_db_task_space_usage",
    "sys.dm_exec_cached_plans",
    "sys.dm_exec_connections",
    "sys.dm_exec_procedure_stats",
    "sys.dm_exec_query_stats",
    "sys.dm_fts_index_population",
    "sys.dm_os_schedulers",
    "sys.dm_os_sys_info",
    "sys.dm_os_tasks",
    "sys.dm_os_waiting_tasks",
    "sys.dm_tran_active_snapshot_database_transactions",
    "sys.dm_tran_active_transactions",
    "sys.dm_tran_database_transactions",
    "sys.dm_tran_session_transactions",
];
/// The views whose page asks for [`PERFORMANCE_READER`] there.
const FOR_PERFORMANCE_READERS: &[&str] = &["sys.dm_tran_persistent_version_store_stats"];
/// The views whose page asks for an administrator there and names no role.
const FOR_ADMINISTRATORS: &[&str] = &["sys.dm_exec_plan_attributes", "sys.dm_exec_query_profiles"];

/// The views that a pool shows with a right on the database. Either their page says so, or it says nothing about a pool.
const FOR_THE_DATABASE: &[&str] = &[
    "sys.dm_cdc_errors",
    "sys.dm_cdc_log_scan_sessions",
    "sys.dm_change_feed_errors",
    "sys.dm_change_feed_log_scan_sessions",
    "sys.dm_database_replica_states",
    "sys.dm_db_index_operational_stats",
    "sys.dm_db_missing_index_group_stats",
    "sys.dm_db_missing_index_group_stats_query",
    "sys.dm_db_missing_index_groups",
    "sys.dm_db_page_info",
    "sys.dm_db_partition_stats",
    "sys.dm_db_resource_stats",
    "sys.dm_db_stats_properties",
    "sys.dm_db_tuning_recommendations",
    "sys.dm_db_wait_stats",
    "sys.dm_db_xtp_table_memory_stats",
    "sys.dm_exec_cursors",
    "sys.dm_exec_input_buffer",
    "sys.dm_exec_query_memory_grants",
    "sys.dm_exec_query_optimizer_memory_gateways",
    "sys.dm_exec_query_plan_stats",
    "sys.dm_exec_requests",
    "sys.dm_exec_sessions",
    "sys.dm_exec_sql_text",
    "sys.dm_exec_text_query_plan",
    "sys.dm_geo_replication_link_status",
    "sys.dm_hadr_database_replica_states",
    "sys.dm_hs_database_log_rate",
    "sys.dm_hs_database_replicas",
    "sys.dm_io_virtual_file_stats",
    "sys.dm_tran_version_store_space_usage",
    "sys.dm_xe_database_session_targets",
    "sys.dm_xe_database_sessions",
];
/// Only a real pool can say who sees these. Two pages ask for a role: the one about locks, and the one about the limits of a
/// database, whose other version shows a login the row of its own database. The one about workers asks for an
/// administrator on the tiers "Standard and Basic" and doesn't mention a pool. The reads ask for them without a role.
const NOBODY_KNOWS: &[&str] = &["sys.dm_os_workers", "sys.dm_tran_locks", "sys.dm_user_db_resource_governance"];

/// Every system view that a statement reads.
pub fn read_by(sql: &str) -> impl Iterator<Item = &str> {
    let names = code(sql)
        .flat_map(|text| text.split(|letter: char| !(letter.is_ascii_alphanumeric() || "._".contains(letter))));
    names.filter(|name| name.starts_with("sys.dm_"))
}

/// A name alone in quotes is only a question about the view. In a longer text it's part of a statement that the server builds.
fn code(sql: &str) -> impl Iterator<Item = &str> {
    sql.split('\'').enumerate().filter(|(at, text)| at % 2 == 0 || text.contains(' ')).map(|(_, text)| text)
}

/// Every view that somebody has decided about.
pub fn decided() -> impl Iterator<Item = &'static str> {
    let lists = [FOR_STATE_READERS, FOR_PERFORMANCE_READERS, FOR_ADMINISTRATORS, FOR_THE_DATABASE, NOBODY_KNOWS];
    lists.into_iter().flatten().copied()
}

/// The role that opens a closed view with the least rights. The pages that name none ask for an administrator, who has both.
pub fn role(view: &str) -> Permission {
    if FOR_PERFORMANCE_READERS.contains(&view) { PERFORMANCE_READER } else { STATE_READER }
}

/// The closed views that a statement reads. Without the role, one of `ends` ends it with an error. One of `costs` costs only a
/// part of the answer, because a `TRY` catches the refusal, or because the statement looks for the role first.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Closed {
    pub ends: Vec<&'static str>,
    pub costs: Vec<&'static str>,
}

pub fn closed(sql: &str) -> Closed {
    let mut closed = Closed::default();
    let without_comments: Vec<_> = sql.lines().map(|line| line.split("--").next().unwrap()).collect();
    let sql = without_comments.join("\n");
    if sql.contains(SERVER_STATE) {
        closed.costs.extend(views(&sql));
        return closed;
    }
    let mut parts = sql.split("BEGIN TRY");
    // Nothing catches an error before the first TRY.
    closed.ends.extend(parts.next().into_iter().flat_map(views));
    for part in parts {
        let (tried, rest) = part.split_once("END TRY").expect("a TRY has an end");
        let (caught, rest) = rest.split_once("END CATCH").expect("a TRY has a CATCH");
        let tolerates = caught.contains(MISSING_RIGHT_ERRORS);
        if tolerates { &mut closed.costs } else { &mut closed.ends }.extend(views(tried));
        closed.ends.extend([caught, rest].into_iter().flat_map(views));
    }
    closed
}

fn views(sql: &str) -> Vec<&'static str> {
    let read: Vec<_> = read_by(sql).collect();
    let closed = [FOR_STATE_READERS, FOR_PERFORMANCE_READERS, FOR_ADMINISTRATORS].into_iter().flatten().copied();
    closed.filter(|view| read.contains(view)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (ends, costs)
    fn found(sql: &str) -> (Vec<&'static str>, Vec<&'static str>) {
        let Closed { ends, costs } = closed(sql);
        (ends, costs)
    }

    #[test]
    fn a_closed_view_ends_a_statement_unless_a_try_or_a_look_at_the_role_comes_first() {
        const TASKS: &str = "SELECT 1 FROM sys.dm_os_tasks";
        let caught = |handler: &str| format!("BEGIN TRY {TASKS} END TRY BEGIN CATCH {handler} END CATCH");
        let tolerant = caught(&format!("IF ERROR_NUMBER() NOT IN({MISSING_RIGHT_ERRORS}) THROW;"));
        let tasks = || vec!["sys.dm_os_tasks"];
        assert_eq!(found(TASKS), (tasks(), vec![]));
        assert_eq!(found(&tolerant), (vec![], tasks()));
        assert_eq!(found(&caught("THROW;")), (tasks(), vec![]), "this one catches no missing right");
        assert_eq!(
            found(&format!("{tolerant} SELECT 1 FROM sys.dm_exec_connections")),
            (vec!["sys.dm_exec_connections"], tasks())
        );
        assert_eq!(found(&format!("IF {SERVER_STATE}=1 {TASKS}")), (vec![], tasks()));
    }

    #[test]
    fn only_a_statement_that_runs_reads_a_view() {
        assert_eq!(found("SELECT 1 FROM sys.dm_exec_requests"), (vec![], vec![]), "a right on the database shows it");
        assert_eq!(found("SELECT OBJECT_ID(N'sys.dm_os_tasks')"), (vec![], vec![]), "it only asks for the name");
        assert_eq!(found("SELECT 1 -- FROM sys.dm_os_tasks"), (vec![], vec![]));
        assert_eq!(found("EXEC(N'SELECT 1 FROM sys.dm_os_tasks')").0, ["sys.dm_os_tasks"]);
    }

    #[test]
    fn a_view_is_in_one_list_and_names_the_least_role_that_opens_it() {
        let views: Vec<_> = decided().collect();
        let each: std::collections::BTreeSet<_> = views.iter().collect();
        assert_eq!(views.len(), each.len());
        assert_eq!(role("sys.dm_os_tasks"), STATE_READER);
        assert_eq!(role("sys.dm_exec_query_profiles"), STATE_READER);
        assert_eq!(role("sys.dm_tran_persistent_version_store_stats"), PERFORMANCE_READER);
    }
}
