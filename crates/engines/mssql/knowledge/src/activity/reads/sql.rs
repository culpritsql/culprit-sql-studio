//! Native activity projections. Scope and optional database identity are requested facts, independent of consumers.
use super::page_server_reads::Availability;
use super::{IdentityDetail, page_server_reads};
use crate::database_identity::catalog;
use crate::rights::HAS_DATABASE_STATE;

pub use crate::activity::FRAME_CLOCK;

/// Hash and merge joins need workspace memory, and a statement that asks for some waits behind the very queries that a
/// poll or a memory investigation has to show.
pub const LOOP_JOINS_ONLY: &str = "OPTION(MAXDOP 1, LOOP JOIN)";

/// SQL Server keeps rows for a second look in tempdb, unless the statement forbids it. A question about waits for a page of
/// tempdb would then wait there itself. The first relation of the statement is read once, and each of the others is asked for
/// one row after the other.
pub const NO_SPOOLS: &str = "OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER,NO_PERFORMANCE_SPOOL)";

/// These reads say who waits for a page of tempdb and who fills it. So they have to answer when nobody gets a page there.
#[cfg(any(test, feature = "native-test-support"))]
pub const WITHOUT_TEMPDB: [&str; 7] = [
    "mssql.page-wait-targets",
    "mssql.page-wait-tasks",
    "mssql.shared-tempdb-page-wait-targets",
    "mssql.focused-page-wait",
    "mssql.focused-shared-tempdb-page-wait",
    "mssql.focused-page-task-holders",
    "mssql.task-space",
];

/// A whole batch for rows that come from [`catalog::ROW`], so the select itself doesn't read `sys.databases` at all.
pub fn frame_beside_its_row(rows: &str, identity: IdentityDetail, context_columns: &str, hints: &str) -> String {
    let select = frame_select(rows, identity, context_columns, hints, catalog::ROW_COMPATIBILITY_LEVEL);
    format!("{FRAME_CLOCK}{}{select}", catalog::read_row(hints))
}

/// Context columns remain present even when OUTER APPLY returns no activity rows.
pub fn frame_select_with_context(rows: &str, identity: IdentityDetail, context_columns: &str) -> String {
    frame_select(rows, identity, context_columns, LOOP_JOINS_ONLY, &compatibility_level())
}

fn compatibility_level() -> String {
    format!("(SELECT compatibility_level FROM sys.databases WHERE {})", catalog::predicate(""))
}

fn frame_select(
    rows: &str,
    identity: IdentityDetail,
    context_columns: &str,
    hints: &str,
    compatibility_level: &str,
) -> String {
    let (identity_columns, identity_join) = match identity {
        IdentityDetail::Endpoint => {
            ("CAST(NULL AS varchar(36)) AS incarnation,CAST(NULL AS varchar(36)) AS physical_incarnation", "")
        }
        IdentityDetail::AzureDatabase => (
            "CONVERT(varchar(36),g.logical_database_guid) AS incarnation,CONVERT(varchar(36),g.physical_database_guid) AS physical_incarnation,CONVERT(nvarchar(128),DATABASEPROPERTYEX(DB_NAME(),'Edition')) AS database_edition",
            "JOIN sys.dm_user_db_resource_governance g ON g.database_id=DB_ID() AND g.database_name=d.database_name",
        ),
    };
    format!(
        r#"SELECT TOP (@P1) /* culprit */
 CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition,
 CAST(DATABASEPROPERTYEX(DB_NAME(),'Updateability') AS nvarchar(32)) AS updateability,
 {replica_id} AS replica_id,
 CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')) AS server_version,
 {compatibility_level} AS compatibility_level,
 CAST(PARSENAME(CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')),4) AS int) AS major,
 SUSER_SNAME() AS reader_login,USER_NAME() AS reader_user,
 CASE WHEN (CAST(SERVERPROPERTY('EngineEdition') AS int)=5 AND
   ({HAS_DATABASE_STATE}=1 OR IS_SRVROLEMEMBER('##MS_ServerStateReader##')=1))
  OR HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE')=1
  OR HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE')=1 THEN 1 ELSE 0 END AS database_wide,
 d.database_name, CONVERT(varchar(40),@at,126)+'Z' AS observed_at,
 CONVERT(varchar(40),@native_now,126) AS native_observed_at,
 {context_columns}{identity_columns}, a.*
FROM (SELECT {current_database_name} AS database_name) d
{identity_join}
OUTER APPLY ({rows}) a
 {hints}"#,
        replica_id = crate::replica::ID_EXPRESSION,
        current_database_name = catalog::CURRENT_DATABASE_NAME
    )
}

/// Request counters opt into their native column capability at the same point as the enclosing frame.
/// Ordinary source-authority projections retain their existing query and do not read this metadata.
pub fn request_frame_query(rows: &str, identity: IdentityDetail) -> String {
    format!("{FRAME_CLOCK}{}", request_frame_select_with_context(rows, identity, ""))
}

pub fn request_frame_select_with_context(rows: &str, identity: IdentityDetail, context_columns: &str) -> String {
    frame_select_with_context(rows, identity, &with_capability(context_columns))
}

/// The same for a question that has to answer while tempdb has no page to give.
pub fn request_frame_without_tempdb(rows: &str, identity: IdentityDetail, context_columns: &str) -> String {
    frame_select(rows, identity, &with_capability(context_columns), NO_SPOOLS, &compatibility_level())
}

pub fn with_capability(context_columns: &str) -> String {
    format!("{} AS request_page_server_read_capability,{context_columns}", page_server_reads::CAPABILITY)
}

/// Where a request works, as [`super::roster::Presence::in_row`] reads it. `of_a_server` holds in a question about a whole
/// server, where the connected database says nothing about a request.
pub(crate) fn scope_of_request(of_a_server: &str) -> String {
    format!("CASE WHEN {of_a_server} THEN 6 WHEN r.database_id=DB_ID() THEN 1 ELSE 5 END AS scope_basis")
}

/// One request projection and decoder own generations, waits, application context and guarded SQL locators.
use crate::activity::REQUEST_COLUMNS;

pub fn request_columns(availability: Availability) -> String {
    format!(
        "{REQUEST_COLUMNS},{} AS request_page_server_read_availability,{} AS request_page_server_reads",
        page_server_reads::current_availability(availability),
        page_server_reads::column(availability, "r")
    )
}

/// The second statement of a poll: what the sessions that the third parameter names are doing.
///
/// Each of them finds its request and its blocker by the number, so this costs the same however many others there are.
pub fn chosen_sessions(identity: IdentityDetail, page_server_reads: Availability) -> String {
    request_frame_query(&chosen_rows(page_server_reads, "", ""), identity)
}

/// The same with columns of another relation. `b` is the session that holds a request up.
pub fn chosen_rows(page_server_reads: Availability, extra_columns: &str, extra_relation: &str) -> String {
    format!(
        r#"SELECT {columns},{session_context}{extra_columns}
 FROM sys.dm_exec_sessions s
 LEFT LOOP JOIN sys.dm_exec_requests r ON r.session_id=s.session_id AND (@P2=0 OR r.database_id=DB_ID())
 LEFT LOOP JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id{extra_relation}
 WHERE SUBSTRING(@P3,s.session_id,1)='1'
"#,
        columns = request_columns(page_server_reads),
        session_context = super::session_context::columns(),
    )
}

#[cfg(test)]
mod tests;
