//! Targeted header/catalog reads only. The provided text contains at most the admitted native page addresses.
//! Page-header access can itself read or latch pages: the small input set is not a latency/physical-I/O guarantee.
//!
//! Everybody can be waiting for a page of tempdb when these questions are asked. So none of them needs one itself: they have
//! no table, no xml and no sort, and nothing that keeps rows for a second look.
use super::super::IdentityDetail;
use super::fields;
use crate::activity::reads::sql::NO_SPOOLS;
use crate::activity::waiting_tasks;
use crate::changing_modules;
use crate::numbers_in_a_text::{NumbersInAText, is_named};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use std::collections::BTreeSet;

/// Which tasks the statement asks for, besides the requests that wait for a page themselves.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TaskRows {
    /// A regular read stays away from them without the documented right.
    Documented,
    /// Somebody asked for them, so SQL Server decides itself whether it shows them.
    Asked,
    /// SQL Server refused them. The requests themselves need less.
    Refused,
}

/// Whoever waits for a page. `@P2` names the sessions that somebody asked about, or is NULL for all of them. So a list about
/// one request has no room for the waits of others. `@P4` is 0 for a whole server.
///
/// A list can be cut. Those who have waited for long are worth an incident, so they are then asked for alone: `@P3` is the
/// shortest wait in milliseconds that the list takes. A sort would need memory that the server can lack right now.
///
/// Only active user requests already reporting page waits are sampled. Reuse the shared request columns/decoder,
/// without idle-transaction probes, SQL text, plans, grouping or ordering in this opt-in diagnostic.
pub fn observation(
    identity: IdentityDetail,
    availability: crate::activity::reads::held::page_server_reads::Availability,
    wanted: TaskRows,
) -> String {
    let columns = super::super::sql::request_columns(availability);
    let scope = super::super::sql::scope_of_request("@P4=0");
    let asked = is_asked_about("r.session_id");
    let others = "JOIN sys.dm_exec_sessions s ON s.session_id=r.session_id
 LEFT JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id
 WHERE r.session_id<>@@SPID AND s.is_user_process=1 AND (@P4=0 OR r.database_id=DB_ID())";
    let requests = format!(
        r#"SELECT {columns},
 CASE WHEN r.request_id IS NULL THEN 1 ELSE 0 END AS no_current_request,
 {scope},
 {task}
 FROM sys.dm_exec_requests r
 {others}
  AND (r.wait_type LIKE 'PAGELATCH[_]%' OR r.wait_type LIKE 'PAGEIOLATCH[_]%') AND r.wait_time>=@P3 AND {asked}"#,
        task = super::task_waits::empty_projection(),
    );
    // A page wait of a request says nothing about its other tasks, and the list of waiting tasks doesn't name the request.
    // https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-waiting-tasks-transact-sql
    let tasks = format!(
        r#"SELECT {columns},0 AS no_current_request,
 {scope},
 {task}
 FROM {waiting} w
 JOIN sys.dm_exec_requests r ON {of_request}
 CROSS APPLY(SELECT r.request_id) task(request_id)
 {others} AND ISNULL(w.wait_duration_ms,0)>=@P3"#,
        of_request = waiting_tasks::OF_REQUEST,
        task = super::task_waits::projection(),
        waiting =
            waiting_tasks::relation(&format!("{} AND {}", waiting_tasks::FOR_A_PAGE, is_asked_about("session_id"))),
    );
    let select = |rows: &str| super::super::sql::request_frame_without_tempdb(rows, identity, TASK_COLUMNS);
    // Azure's role-specific documentation demonstrates this membership function in user databases, while
    // the general function documentation says it can return 0 there. Only a positive result grants admission;
    // 0/NULL never establish task absence. No virtual-master or owner-name probe is made.
    // https://learn.microsoft.com/azure/azure-sql/database/security-server-roles#c-complete-example-add-a-login-to-a-server-level-role-retrieve-metadata-for-role-membership-and-permissions-and-run-a-test-query
    let listed = match wanted {
        TaskRows::Documented => format!("IF @task_visibility=1 {}", waiting_tasks::list_them()),
        TaskRows::Asked => waiting_tasks::list_them(),
        TaskRows::Refused => String::new(),
    };
    let statement = match wanted {
        TaskRows::Refused => select(&requests),
        _ => waiting_tasks::only_if_listed(&select(&format!("{tasks}\nUNION ALL\n{requests}")), &select(&requests)),
    };
    format!("{}{}{}{listed}{statement}", super::super::sql::FRAME_CLOCK, task_visibility(), waiting_tasks::UNLISTED)
}

fn is_asked_about(session: &str) -> String {
    format!("(@P2 IS NULL OR {})", is_named(&format!("CONVERT(varchar(11),{session})"), "@P2"))
}

/// What each row says about the tasks as a whole.
pub const TASK_COLUMNS: &str = "@task_visibility AS task_visibility,@waits_listed AS waits_listed,";

/// Whether the login has the documented right to see tasks.
pub fn task_visibility() -> String {
    format!("DECLARE /* culprit */ @task_visibility bit={};\n", super::super::visibility::SERVER_STATE)
}

/// A durable focus admits only its original native request. It never selects a replacement population. `@P4` is 0 if the
/// question is about a request of a whole server.
pub fn focused_observation(
    identity: IdentityDetail,
    availability: crate::activity::reads::held::page_server_reads::Availability,
) -> String {
    let rows = format!(
        r#"SELECT {request},
 CASE WHEN r.request_id IS NULL THEN 1 ELSE 0 END AS no_current_request,
 {scope}
 FROM sys.dm_exec_requests r
 JOIN sys.dm_exec_sessions s ON s.session_id=r.session_id
 LEFT JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id
 WHERE r.session_id=@P2 AND r.request_id=@P3 AND r.session_id<>@@SPID AND s.is_user_process=1"#,
        request = super::super::sql::request_columns(availability),
        scope = super::super::sql::scope_of_request("@P4=0"),
    );
    let frame = super::super::sql::request_frame_without_tempdb(&rows, identity, "");
    format!("{}{frame}", super::super::sql::FRAME_CLOCK)
}

/// The pages of one statement, in one text parameter.
const PAGES: NumbersInAText<3> =
    NumbersInAText::new(super::MAX_PAGES, [("database_id", 5), ("file_id", 5), ("page_id", 11)]);

/// Whose pages a statement asks for. Each database has a parameter of its own. A condition alone can't promise that a
/// function never sees a page of the other one, because SQL Server may call it before it filters.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PagesOf {
    RequestDatabase,
    SharedTempdb,
    Both,
    /// Of any database of the server. Its catalog would need a connection there, so [`names_elsewhere`] asks for the names.
    AnyDatabase,
}

impl PagesOf {
    pub const ALL: [Self; 4] = [Self::RequestDatabase, Self::SharedTempdb, Self::Both, Self::AnyDatabase];
}

/// Only a server since 2019 has the function.
pub fn headers(of: PagesOf) -> String {
    let request = |parameter| header_select("DB_ID()", "sys", "a.database_id=DB_ID()", parameter);
    let shared = |parameter| header_select("2", "tempdb.sys", "a.database_id=2 AND DB_ID(N'tempdb')=2", parameter);
    let selected = match of {
        PagesOf::RequestDatabase => request("@P1"),
        PagesOf::SharedTempdb => shared("@P1"),
        PagesOf::Both => format!("{}\nUNION ALL\n{}", request("@P1"), shared("@P2")),
        PagesOf::AnyDatabase => header_select_without_catalog("@P1"),
    };
    format!("DECLARE /* culprit */ @at datetime2=SYSUTCDATETIME();\n{selected}\n{NO_SPOOLS}")
}

/// The parameter with these pages. The statement gives each one its place in it.
pub fn pages(addresses: &[super::PageAddress]) -> Result<SqlParameter> {
    PAGES.parameter(addresses.iter().map(|page| [page.database, page.file, page.page].map(i64::from)))
}

/// The tables that pages of other databases belong to, each once.
const TABLES: NumbersInAText<2> = NumbersInAText::new(super::MAX_PAGES, [("database_id", 5), ("object_id", 11)]);

/// What the tables are called in databases that the connection isn't in. SQL Server answers a login that may see the table
/// there, and NULL to any other one. While somebody changes a table, its name has to wait, so it's left out.
pub fn names_elsewhere() -> String {
    let readable = changing_modules::readable(&changing_modules::named("a.database_id", "a.object_id"));
    let name = |function: &str| format!("CASE WHEN {readable} THEN {function}(a.object_id,a.database_id) END");
    format!(
        "{probe}SELECT /* culprit */ a.database_id,a.object_id,{schema} AS schema_name,{table} AS object_name\nFROM {tables} a\n{NO_SPOOLS}",
        probe = changing_modules::probe_listed_names("@P2"),
        schema = name("OBJECT_SCHEMA_NAME"),
        table = name("OBJECT_NAME"),
        tables = TABLES.relation("@P1"),
    )
}

/// The parameters of [`names_elsewhere`].
pub fn tables(tables: &BTreeSet<(u32, i32)>) -> Result<Vec<SqlParameter>> {
    let numbers = TABLES.parameter(tables.iter().map(|&(database, object)| [database.into(), object.into()]))?;
    Ok(vec![numbers, SqlParameter::Text(changing_modules::listed_names(tables.iter().copied()))])
}

/// The header alone. A page is there if its file is long enough, and the counters of the files know that for each database.
fn header_select_without_catalog(parameter: &str) -> String {
    let present = "a.page_id<f.pages";
    let nothing = FROM_THE_CATALOG.map(|(name, kind)| format!("CAST(NULL AS {kind}) AS {name}")).join(",");
    format!(
        r#"
SELECT /* culprit */
 a.ordinal,a.database_id AS target_database_id,a.file_id AS target_file_id,a.page_id AS target_page_id,
 CONVERT(varchar(40),@at,126)+'Z' AS observed_at,
 {header},
 {nothing}
FROM {pages} a
OUTER APPLY(SELECT TOP (1) f.size_on_disk_bytes/8192 AS pages FROM sys.dm_io_virtual_file_stats(a.database_id,a.file_id) f) f
OUTER APPLY(SELECT TOP (1) i.* FROM sys.dm_db_page_info(CASE WHEN {present} THEN a.database_id ELSE DB_ID() END,
  CASE WHEN {present} THEN a.file_id ELSE 1 END,CASE WHEN {present} THEN a.page_id ELSE 0 END,'LIMITED') i WHERE {present}) p"#,
        header = fields::projection(),
        pages = PAGES.relation(parameter),
    )
}

/// What `HeaderRecord` reads besides the header.
pub const FROM_THE_CATALOG: [(&str, &str); 15] = [
    ("file_guid", "varchar(36)"),
    ("file_create_lsn", "varchar(30)"),
    ("file_type", "tinyint"),
    ("file_state", "tinyint"),
    ("catalog_object_id", "int"),
    ("schema_name", "sysname"),
    ("object_name", "sysname"),
    ("object_created_without_offset", "varchar(40)"),
    ("object_modified_without_offset", "varchar(40)"),
    ("catalog_index_id", "int"),
    ("index_name", "sysname"),
    ("index_type", "tinyint"),
    ("catalog_partition_id", "bigint"),
    ("catalog_hobt_id", "bigint"),
    ("catalog_partition_number", "int"),
];

/// A page has one header. SQL Server expects a thousand from the function, and would reserve memory to sort them: the
/// read would wait in the same queue as the requests of a memory incident.
///
/// The function fails for a page that isn't there, and would take the headers of all other pages with it. Such a page gets
/// an empty header instead. The arguments are guarded as well, because SQL Server may call the function before it filters.
fn header_select(database: &str, catalog: &str, guard: &str, parameter: &str) -> String {
    let present = "f.type=0 AND f.state=0 AND a.page_id<f.size";
    format!(
        r#"
SELECT /* culprit */
 a.ordinal,a.database_id AS target_database_id,a.file_id AS target_file_id,a.page_id AS target_page_id,
 CONVERT(varchar(40),@at,126)+'Z' AS observed_at,
 {header},
 CONVERT(varchar(36),f.file_guid) AS file_guid,CONVERT(varchar(30),f.create_lsn) AS file_create_lsn,
 f.type AS file_type,f.state AS file_state,
 o.object_id AS catalog_object_id,s.name AS schema_name,o.name AS object_name,
 CONVERT(varchar(40),CAST(o.create_date AS datetime2),126) AS object_created_without_offset,
 CONVERT(varchar(40),CAST(o.modify_date AS datetime2),126) AS object_modified_without_offset,
 i.index_id AS catalog_index_id,i.name AS index_name,i.type AS index_type,
 part.partition_id AS catalog_partition_id,part.hobt_id AS catalog_hobt_id,
 part.partition_number AS catalog_partition_number
FROM {pages} a
LEFT JOIN {catalog}.database_files f ON f.file_id=a.file_id
OUTER APPLY(SELECT TOP (1) i.* FROM sys.dm_db_page_info({database},CASE WHEN {present} THEN a.file_id ELSE 1 END,
  CASE WHEN {present} THEN a.page_id ELSE 0 END,'LIMITED') i WHERE {present}) p
LEFT JOIN {catalog}.all_objects o ON o.object_id=p.object_id
LEFT JOIN {catalog}.schemas s ON s.schema_id=o.schema_id
LEFT JOIN {catalog}.indexes i ON i.object_id=p.object_id AND i.index_id=p.index_id
LEFT JOIN {catalog}.partitions part ON part.object_id=p.object_id AND part.index_id=p.index_id AND part.partition_id=p.partition_id
WHERE {guard}"#,
        header = fields::projection(),
        pages = PAGES.relation(parameter),
    )
}
