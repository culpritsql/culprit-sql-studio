//! Targeted header/catalog reads only. The provided XML contains at most the admitted native page addresses.
//! Page-header access can itself read or latch pages: the small input set is not a latency/physical-I/O guarantee.
use super::super::IdentityDetail;
use super::fields;
use crate::activity::waiting_tasks;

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

/// Whoever waits for a page. `@P2` names the sessions that somebody asked about, as a 1 at the position of each number, or
/// is NULL for all of them. So a list about one request has no room for the waits of others.
///
/// A list can be cut. The tasks that have waited for `@P3` milliseconds come first, because they are worth an incident.
/// Nothing sorts them, because a sort needs memory that the server can lack right now.
///
/// Only active user requests already reporting page waits are sampled. Reuse the shared request columns/decoder,
/// without idle-transaction probes, SQL text, plans, grouping or ordering in this opt-in diagnostic.
pub fn observation(
    identity: IdentityDetail,
    availability: crate::activity::reads::held::page_server_reads::Availability,
    wanted: TaskRows,
) -> String {
    let requests = format!(
        r#"SELECT {request},
 CASE WHEN r.request_id IS NULL THEN 1 ELSE 0 END AS no_current_request,
 CASE WHEN r.database_id=DB_ID() THEN 1 ELSE 5 END AS scope_basis,
 {task}
 FROM sys.dm_exec_requests r
 JOIN sys.dm_exec_sessions s ON s.session_id=r.session_id
 LEFT JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id
 WHERE r.session_id<>@@SPID AND s.is_user_process=1 AND r.database_id=DB_ID()
  AND (r.wait_type LIKE 'PAGELATCH[_]%' OR r.wait_type LIKE 'PAGEIOLATCH[_]%') AND {asked}"#,
        asked = is_asked_about("r.session_id"),
        request = super::super::sql::request_columns(availability),
        task = super::task_waits::empty_projection(),
    );
    // SQL Server lists all of its tasks for each read of them. TOP bounds only what comes back, and this entire explicit
    // profile stays CostUnqualified. The list of waiting tasks has no request_id: dm_os_tasks supplies that native
    // association, including MARS requests.
    // https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-tasks-transact-sql
    let of_tasks = |waited: &str| {
        format!(
            r#"SELECT {request},0 AS no_current_request,1 AS scope_basis,
 {task}
 FROM @waiting w
 JOIN sys.dm_os_tasks task ON task.task_address=w.task_address
  AND task.session_id=w.session_id AND task.exec_context_id=w.exec_context_id
 JOIN sys.dm_exec_requests r ON r.session_id=task.session_id AND r.request_id=task.request_id
 JOIN sys.dm_exec_sessions s ON s.session_id=r.session_id
 LEFT JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id
 WHERE r.session_id<>@@SPID AND s.is_user_process=1 AND r.database_id=DB_ID() AND ISNULL(w.wait_duration_ms,0){waited}"#,
            request = super::super::sql::request_columns(availability),
            task = super::task_waits::projection(),
        )
    };
    let rows = [of_tasks(">=@P3"), requests.clone(), of_tasks("<@P3")].join("\nUNION ALL\n");
    let select = |rows: &str| super::super::sql::request_frame_select_with_context(rows, identity, TASK_COLUMNS);
    // Azure's role-specific documentation demonstrates this membership function in user databases, while
    // the general function documentation says it can return 0 there. Only a positive result grants admission;
    // 0/NULL never establish task absence. No virtual-master or owner-name probe is made.
    // https://learn.microsoft.com/azure/azure-sql/database/security-server-roles#c-complete-example-add-a-login-to-a-server-level-role-retrieve-metadata-for-role-membership-and-permissions-and-run-a-test-query
    let listed = format!("{} AND {}", waiting_tasks::FOR_A_PAGE, is_asked_about("session_id"));
    let tasks = || format!("{}{}", waiting_tasks::list(&listed), select(&rows));
    let statement = match wanted {
        TaskRows::Documented => {
            let (tasks, requests) = (tasks(), select(&requests));
            format!("IF @task_visibility=1\nBEGIN\n{tasks}\nEND\nELSE\nBEGIN\n{requests}\nEND")
        }
        TaskRows::Asked => tasks(),
        TaskRows::Refused => select(&requests),
    };
    format!("{}{}{statement}", super::super::sql::FRAME_CLOCK, declared())
}

fn is_asked_about(session: &str) -> String {
    format!("(@P2 IS NULL OR SUBSTRING(@P2,{session},1)='1')")
}

/// What each row says about the tasks as a whole. [`declared`] has the values.
pub const TASK_COLUMNS: &str = "@task_visibility AS task_visibility,@waits_listed AS waits_listed,";

pub fn declared() -> String {
    let permission = super::super::visibility::SERVER_STATE;
    format!("DECLARE /* culprit */ @task_visibility bit={permission};\n{}", waiting_tasks::DECLARED)
}

/// A durable focus admits only its original native request. It never selects a replacement population.
pub fn focused_observation(
    identity: IdentityDetail,
    availability: crate::activity::reads::held::page_server_reads::Availability,
) -> String {
    let rows = format!(
        r#"SELECT {request},
 CASE WHEN r.request_id IS NULL THEN 1 ELSE 0 END AS no_current_request,
 CASE WHEN r.database_id=DB_ID() THEN 1 ELSE 5 END AS scope_basis
 FROM sys.dm_exec_requests r
 JOIN sys.dm_exec_sessions s ON s.session_id=r.session_id
 LEFT JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id
 WHERE r.session_id=@P2 AND r.request_id=@P3 AND r.session_id<>@@SPID AND s.is_user_process=1"#,
        request = super::super::sql::request_columns(availability)
    );
    super::super::sql::request_frame_query(&rows, identity)
}

pub fn headers() -> String {
    headers_in("DB_ID()", "sys", "a.database_id=DB_ID()")
}

pub fn shared_tempdb_headers() -> String {
    headers_in("2", "tempdb.sys", "a.database_id=2 AND DB_ID(N'tempdb')=2")
}

pub fn headers_with_shared_tempdb() -> String {
    // Distinct XML populations fence the function arguments before relational optimization. WHERE alone
    // cannot guarantee that a function will never see a foreign page from the other branch.
    let request = header_select("DB_ID()", "sys", "a.database_id=DB_ID()", "/pages/request_database/page");
    let shared =
        header_select("2", "tempdb.sys", "a.database_id=2 AND DB_ID(N'tempdb')=2", "/pages/shared_tempdb/page");
    format!("{}\n{request}\nUNION ALL\n{shared}\nOPTION(MAXDOP 1,LOOP JOIN)", header_clock())
}

fn headers_in(database: &str, catalog: &str, guard: &str) -> String {
    format!(
        "{}\n{}\nOPTION(MAXDOP 1,LOOP JOIN)",
        header_clock(),
        header_select(database, catalog, guard, "/pages/page")
    )
}

fn header_clock() -> &'static str {
    "DECLARE /* culprit */ @targets xml=CAST(@P1 AS xml),@at datetime2=SYSUTCDATETIME();"
}

/// A page has one header. SQL Server expects a thousand from the function, and would reserve memory to sort them: the
/// read would wait in the same queue as the requests of a memory incident.
///
/// The function fails for a page that isn't there, and would take the headers of all other pages with it. Such a page gets
/// an empty header instead. The arguments are guarded as well, because SQL Server may call the function before it filters.
fn header_select(database: &str, catalog: &str, guard: &str, path: &str) -> String {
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
FROM @targets.nodes('{path}') t(n)
CROSS APPLY(SELECT t.n.value('@ordinal[1]','int') AS ordinal,t.n.value('@database[1]','int') AS database_id,
 t.n.value('@file[1]','int') AS file_id,t.n.value('@page[1]','int') AS page_id) a
LEFT JOIN {catalog}.database_files f ON f.file_id=a.file_id
OUTER APPLY(SELECT TOP (1) i.* FROM sys.dm_db_page_info({database},CASE WHEN {present} THEN a.file_id ELSE 1 END,
  CASE WHEN {present} THEN a.page_id ELSE 0 END,'LIMITED') i WHERE {present}) p
LEFT JOIN {catalog}.all_objects o ON o.object_id=p.object_id
LEFT JOIN {catalog}.schemas s ON s.schema_id=o.schema_id
LEFT JOIN {catalog}.indexes i ON i.object_id=p.object_id AND i.index_id=p.index_id
LEFT JOIN {catalog}.partitions part ON part.object_id=p.object_id AND part.index_id=p.index_id AND part.partition_id=p.partition_id
WHERE {guard}"#,
        header = fields::projection()
    )
}
