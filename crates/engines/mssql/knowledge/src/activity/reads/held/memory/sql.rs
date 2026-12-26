use super::*;

/// When the server began to read, in the type of the login times and the grants. It rounds, so without the same rounding a
/// login could seem to be earlier than it was.
const GRANT_OBSERVED: &str = "CONVERT(varchar(40),CAST(CAST(@native_now AS datetime) AS datetime2),126)";

/// The requests of this database that have or await memory. Both statements have to mean the same ones.
const REQUESTS: &str = r#" FROM sys.dm_exec_query_memory_grants mg
 LEFT JOIN sys.dm_exec_requests r ON r.session_id=mg.session_id AND r.request_id=mg.request_id
 LEFT JOIN sys.dm_exec_sessions s ON s.session_id=mg.session_id"#;
const OF_THIS_DATABASE: &str = r#"
 WHERE mg.session_id>0 AND mg.session_id<>@@SPID
  AND (s.is_user_process=1 OR s.session_id IS NULL)
  AND (r.database_id=DB_ID() OR NULLIF(r.database_id,0) IS NULL)"#;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Described {
    Everybody,
    /// Those whom the second parameter names.
    Chosen,
}

/// Everybody in the queue with the few numbers that decide who is described.
pub fn reservations() -> String {
    format!(
        r#"SELECT TOP (@P1) /* culprit */ mg.session_id,mg.request_id,mg.pool_id,mg.resource_semaphore_id AS semaphore_id,
  mg.granted_memory_kb,mg.is_next_candidate
{REQUESTS}{OF_THIS_DATABASE} {hints}"#,
        hints = super::super::sql::QueryPolicy::MemoryDiagnostic.hints()
    )
}

pub fn observation(
    layout: &fields::Layout,
    identity: IdentityDetail,
    availability: crate::activity::reads::held::page_server_reads::Availability,
    described: Described,
) -> String {
    let chosen = match described {
        Described::Everybody => "",
        // Without the binary collation, SQL Server compares by the rules of a language, which took four times the CPU.
        Described::Chosen => {
            "\n  AND CHARINDEX(CONCAT(',',mg.session_id,':',mg.request_id,',') COLLATE Latin1_General_100_BIN2,@P2)>0"
        }
    };
    let rows = format!(
        r#"SELECT {request},
  CASE WHEN r.request_id IS NULL THEN 1 ELSE 0 END AS no_current_request,
  CASE WHEN r.database_id=DB_ID() THEN 1 ELSE 5 END AS scope_basis,
  CAST(NULL AS bigint) AS transaction_id,CAST(NULL AS varchar(40)) AS transaction_start,
  mg.session_id AS grant_session_id,mg.request_id AS grant_request_id,
  CONVERT(varchar(40),CAST(mg.request_time AS datetime2),126) AS grant_requested_without_offset,
  CONVERT(varchar(40),CAST(mg.grant_time AS datetime2),126) AS grant_granted_without_offset,
  {GRANT_OBSERVED} AS grant_observed_without_offset,
  CONVERT(varchar(128),mg.sql_handle,2) AS grant_sql_handle,
  CONVERT(varchar(128),mg.plan_handle,2) AS grant_plan_handle,
  CONVERT(varchar(128),r.plan_handle,2) AS request_plan_handle,
  mg.pool_id AS grant_pool_id,mg.group_id AS grant_group_id,mg.resource_semaphore_id AS grant_semaphore_id,
  {counters}
{REQUESTS}
 LEFT JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id
 {resource_join}{OF_THIS_DATABASE}{chosen}"#,
        request = super::super::sql::request_columns(availability),
        counters = layout.projection(),
        resource_join = layout.resource_join(),
    );
    // No ranking, grouping, plans or full text in the current-grant probe. Those could add a memory grant to the
    // diagnostic itself. The row cap still does not bound all work of native DMV/session/request joins.
    super::super::sql::request_frame_query(&rows, identity, super::super::sql::QueryPolicy::MemoryDiagnostic)
}
