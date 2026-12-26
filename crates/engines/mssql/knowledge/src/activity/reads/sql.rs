//! Native activity projections. Scope and optional database identity are requested facts, independent of consumers.
use super::page_server_reads::Availability;
use super::{IdentityDetail, page_server_reads};

pub use crate::activity::QueryPolicy;

/// Context and visibility are identical for the ordinary activity and explicit request-resource profiles.
pub fn frame_query(rows: &str, identity: IdentityDetail, policy: QueryPolicy) -> String {
    format!("{FRAME_CLOCK}{}", frame_select(rows, identity, policy))
}

pub use crate::activity::FRAME_CLOCK;

/// What a poll keeps when there are more sessions than it takes. A blocker comes before those that wait for it, so a
/// waiter is never shown without the blocker that SQL Server named, as long as that session is visible at all.
///
/// SQL Server reserves memory for this sort. For the poll of an instance SQL Server 2022 reserved between 3,856 and
/// 4,640 KB with 51 to 1,051 sessions, and for the poll of a database up to 3,200 KB. A statement that wants more than
/// 5,120 KB waits in the queue for large grants, behind the very queries that a poll has to see. So measure it again when
/// the poll reads another column.
const MOST_USEFUL_FIRST: &str = "ORDER BY CASE WHEN a.reported_blocker=1 THEN 0
  WHEN NULLIF(a.blocking_session_id,a.session_id)<>0 THEN 1
  WHEN a.request_id IS NOT NULL AND a.wait_type IS NOT NULL THEN 2 WHEN a.request_id IS NOT NULL THEN 3
  WHEN a.open_transaction_count>0 THEN 4 ELSE 5 END,
 CASE WHEN NULLIF(a.blocking_session_id,a.session_id)<>0 THEN a.wait_ms ELSE a.elapsed_ms END DESC,
 COALESCE(a.transaction_start,'9999'),a.session_id,a.request_id";
/// The number of rows before `TOP` takes its part of them.
pub(super) const ROWS_IN_SCOPE: &str = "rows_in_scope";
/// How many of these rows wait, run a request, or only have a transaction open.
pub(super) const ROWS_WAITING: &str = "rows_waiting";
pub(super) const ROWS_RUNNING: &str = "rows_running";
pub(super) const ROWS_IDLE_IN_TRANSACTION: &str = "rows_idle_in_transaction";

/// Every count uses the same window, so the server goes through the rows once for all of them. The three counts of a kind
/// added up to 56 KB to the reserved memory and no processor time that could be measured.
fn counted_rows() -> String {
    let of = |rows: &str, name: &str| format!("SUM(CASE WHEN {rows} THEN 1 ELSE 0 END) OVER() AS {name},");
    [
        format!("COUNT_BIG(*) OVER() AS {ROWS_IN_SCOPE},"),
        of("a.request_id IS NOT NULL AND (a.wait_type IS NOT NULL OR a.blocking_session_id<>0)", ROWS_WAITING),
        of("a.request_id IS NOT NULL", ROWS_RUNNING),
        of(
            "a.request_id IS NULL AND (a.transaction_id IS NOT NULL OR a.open_transaction_count>0)",
            ROWS_IDLE_IN_TRANSACTION,
        ),
    ]
    .concat()
}

/// Conditional projections share one native point clock without redeclaring batch-scoped SQL variables.
pub fn frame_select(rows: &str, identity: IdentityDetail, policy: QueryPolicy) -> String {
    frame_select_with_context(rows, identity, policy, "")
}

/// Context columns remain present even when OUTER APPLY returns no activity rows.
pub fn frame_select_with_context(
    rows: &str,
    identity: IdentityDetail,
    policy: QueryPolicy,
    context_columns: &str,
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
    let (counted, ordering) = if matches!(policy, QueryPolicy::Activity { .. }) {
        (counted_rows(), MOST_USEFUL_FIRST)
    } else {
        (String::new(), "")
    };
    let hints = policy.hints();
    format!(
        r#"SELECT TOP (@P1) /* culprit */
 CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition,
 CAST(DATABASEPROPERTYEX(DB_NAME(),'Updateability') AS nvarchar(32)) AS updateability,
 {replica_id} AS replica_id,
 CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')) AS server_version,
 (SELECT compatibility_level FROM sys.databases WHERE {catalog_predicate}) AS compatibility_level,
 CAST(PARSENAME(CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')),4) AS int) AS major,
 SUSER_SNAME() AS reader_login,USER_NAME() AS reader_user,
 CASE WHEN (CAST(SERVERPROPERTY('EngineEdition') AS int)=5 AND
   (HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','VIEW DATABASE STATE')=1 OR IS_SRVROLEMEMBER('##MS_ServerStateReader##')=1))
  OR HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE')=1
  OR HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE')=1 THEN 1 ELSE 0 END AS database_wide,
 d.database_name, CONVERT(varchar(40),@at,126)+'Z' AS observed_at,
 CONVERT(varchar(40),@native_now,126) AS native_observed_at,
 {counted}{context_columns}{identity_columns}, a.*
FROM (SELECT {current_database_name} AS database_name) d
{identity_join}
OUTER APPLY ({rows}) a
{ordering} {hints}"#,
        replica_id = crate::replica::ID_EXPRESSION,
        catalog_predicate = crate::database_identity::catalog::predicate(""),
        current_database_name = crate::database_identity::catalog::CURRENT_DATABASE_NAME
    )
}

/// Request counters opt into their native column capability at the same point as the enclosing frame.
/// Ordinary source-authority projections retain their existing query and do not read this metadata.
pub fn request_frame_query(rows: &str, identity: IdentityDetail, policy: QueryPolicy) -> String {
    format!("{FRAME_CLOCK}{}", request_frame_select_with_context(rows, identity, policy, ""))
}

pub fn request_frame_select_with_context(
    rows: &str,
    identity: IdentityDetail,
    policy: QueryPolicy,
    context_columns: &str,
) -> String {
    let context = format!("{} AS request_page_server_read_capability,{context_columns}", page_server_reads::CAPABILITY);
    frame_select_with_context(rows, identity, policy, &context)
}

/// What the statement of a poll may ask for, and not every server has.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RequestFields {
    pub page_server_reads: Availability,
    /// What Query Store calls the running statement.
    pub statement_names: bool,
    /// The hint that keeps the memory of the statement from growing with each run.
    pub memory_hint: bool,
}
impl RequestFields {
    /// Every server has the other fields.
    pub const COMMON: Self =
        Self { page_server_reads: Availability::Unknown, statement_names: false, memory_hint: false };

    pub fn policy(self) -> QueryPolicy {
        QueryPolicy::Activity { keeps_memory: self.memory_hint }
    }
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

pub fn metadata(identity: IdentityDetail, fields: RequestFields) -> String {
    let rows = census_rows(fields, "", "", true);
    request_frame_query(&rows, identity, fields.policy())
}

pub fn census_metadata(
    identity: IdentityDetail,
    fields: RequestFields,
    scope: &super::census_scope::CensusScope,
) -> String {
    census_query(identity, fields, scope.is_database())
}

pub(crate) fn census_query(identity: IdentityDetail, fields: RequestFields, database_scope: bool) -> String {
    super::idle_connections::query(identity, fields, database_scope)
}

/// The oldest transaction of each session. A transaction has a row for each database that it touched. SQL Server expects so
/// many of them that it asked for 7 MB to sort them, and above 5 MB a poll waits in the queue for large grants. So each
/// transaction counts once first. Only the log of tempdb, database 2, is never limited or sent anywhere.
pub(super) const TRANSACTIONS: &str = " LEFT MERGE JOIN (
  SELECT st.session_id,st.transaction_id,st.is_user_transaction,at.transaction_begin_time AS transaction_start,
   dt.database_id,dt.log_bytes,
   ROW_NUMBER() OVER (PARTITION BY st.session_id ORDER BY at.transaction_begin_time,st.transaction_id) AS ordinal
  FROM sys.dm_tran_session_transactions st
  INNER MERGE JOIN (SELECT d.transaction_id,MIN(d.database_id) AS database_id,
    SUM(CASE WHEN d.database_id<>2 THEN d.database_transaction_log_bytes_used ELSE 0 END) AS log_bytes
   FROM sys.dm_tran_database_transactions d
   WHERE @P2=0 OR d.database_id=DB_ID() GROUP BY d.transaction_id) dt ON dt.transaction_id=st.transaction_id
  INNER MERGE JOIN sys.dm_tran_active_transactions at ON at.transaction_id=st.transaction_id
 ) tx ON tx.session_id=s.session_id AND tx.ordinal=1";
/// The same columns for a login that may not read these views.
pub(super) const NO_TRANSACTIONS: &str = " OUTER APPLY (
  SELECT CAST(NULL AS bigint) AS transaction_id,CAST(NULL AS bit) AS is_user_transaction,
   CAST(NULL AS datetime) AS transaction_start,CAST(NULL AS int) AS database_id,CAST(NULL AS bigint) AS log_bytes
 ) tx";

/// The rows of a lock wait. Sorted by the blocker, whole rows of 450 sessions didn't fit into the memory of their sort. So
/// each request finds its blocker while the rows are still short.
pub fn blocked_rows(fields: RequestFields, extra_columns: &str, extra_relation: &str) -> String {
    let requests = " LEFT MERGE JOIN (sys.dm_exec_requests r
   LEFT MERGE JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id)
  ON r.session_id=s.session_id AND (@P2=0 OR r.database_id=DB_ID())";
    session_rows(fields, extra_columns, extra_relation, true, requests)
}

pub fn census_rows(fields: RequestFields, extra_columns: &str, extra_relation: &str, database_scope: bool) -> String {
    // The other order asks for more than 5 MB in the poll of a whole instance.
    let requests =
        " LEFT MERGE JOIN sys.dm_exec_requests r ON r.session_id=s.session_id AND (@P2=0 OR r.database_id=DB_ID())
 LEFT MERGE JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id";
    session_rows(fields, extra_columns, extra_relation, database_scope, requests)
}

fn session_rows(
    fields: RequestFields,
    extra_columns: &str,
    extra_relation: &str,
    database_scope: bool,
    requests: &str,
) -> String {
    let columns = request_columns(fields.page_server_reads);
    let scope_basis = if database_scope {
        "CASE WHEN r.request_id IS NOT NULL THEN CASE WHEN r.database_id=DB_ID() THEN 1
   WHEN roles.blocks_database=1 THEN 4 ELSE 5 END
   WHEN tx.database_id=DB_ID() THEN 2 WHEN s.database_id=DB_ID() THEN 3
   WHEN roles.blocks_database=1 THEN 4 ELSE 5 END"
    } else {
        "6"
    };
    // Enumerate each DMV once per projection. A correlated TOP or nested loop can
    // rescan all transactions or requests for every sleeping session in the pool.
    // Keep every MARS request but only the earliest in-scope transaction per session.
    // The workers of a parallel request wait for each other. That makes no session a blocker.
    let session_context = format!("{}{extra_columns}", super::session_context::columns(fields.statement_names));
    format!(
        r#"SELECT {columns},{session_context},
  COALESCE(roles.blocks_request,0) AS reported_blocker,
  CASE WHEN r.request_id IS NULL AND COALESCE(roles.has_request,0)=0 THEN 1 ELSE 0 END AS no_current_request,
  {scope_basis} AS scope_basis,
  tx.transaction_id,CONVERT(varchar(40),CAST(tx.transaction_start AS datetime2),126) AS transaction_start
 FROM sys.dm_exec_sessions s
 LEFT MERGE JOIN (
  SELECT actor.session_id,MAX(actor.has_request) AS has_request,MAX(actor.blocks_request) AS blocks_request,
   MAX(actor.blocks_database) AS blocks_database
  FROM sys.dm_exec_requests observed
  CROSS APPLY (VALUES (observed.session_id,1,0,0),
   (NULLIF(observed.blocking_session_id,observed.session_id),0,1,CASE WHEN observed.database_id=DB_ID() THEN 1 ELSE 0 END))
   actor(session_id,has_request,blocks_request,blocks_database)
  WHERE actor.session_id>0 GROUP BY actor.session_id
 ) roles ON roles.session_id=s.session_id
{requests}
{TRANSACTIONS}{extra_relation}
 WHERE s.is_user_process=1 AND s.session_id<>@@SPID
  AND (@P2=0 OR r.request_id IS NOT NULL OR s.database_id=DB_ID() OR (s.open_transaction_count>0 AND tx.transaction_id IS NOT NULL)
   OR roles.blocks_database=1)
"#
    )
}
