//! Native activity projections. Scope and optional database identity are requested facts, independent of consumers.
use super::{
    IdentityDetail,
    page_server_reads::{self, Availability},
};

pub(crate) use culprit_mssql_knowledge::activity::QueryPolicy;

/// Context and visibility are identical for the ordinary activity and explicit request-resource profiles.
pub(crate) fn frame_query(rows: &str, identity: IdentityDetail, policy: QueryPolicy) -> String {
    format!("{FRAME_CLOCK}{}", frame_select(rows, identity, policy))
}

pub(super) const FRAME_CLOCK: &str = concat!(
    include_str!("../database_identity/catalog_binding.sql"),
    "\nDECLARE /* culprit */ @at datetime2=SYSUTCDATETIME(), @native_now datetime2=SYSDATETIME();\n"
);

/// Conditional projections share one native point clock without redeclaring batch-scoped SQL variables.
pub(super) fn frame_select(rows: &str, identity: IdentityDetail, policy: QueryPolicy) -> String {
    frame_select_with_context(rows, identity, policy, "")
}

/// Context columns remain present even when OUTER APPLY returns no activity rows.
pub(super) fn frame_select_with_context(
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
            "CONVERT(varchar(36),g.logical_database_guid) AS incarnation,CONVERT(varchar(36),g.physical_database_guid) AS physical_incarnation",
            "JOIN sys.dm_user_db_resource_governance g ON g.database_id=DB_ID() AND g.database_name=d.database_name",
        ),
    };
    let ordering = if matches!(policy, QueryPolicy::Activity) {
        "ORDER BY CASE WHEN a.request_id IS NOT NULL THEN 0 WHEN a.open_transaction_count>0 THEN 1 WHEN a.reported_blocker=1 THEN 2 ELSE 3 END,a.session_id,a.request_id"
    } else {
        ""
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
 {context_columns}{identity_columns}, a.*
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
pub(crate) fn request_frame_query(rows: &str, identity: IdentityDetail, policy: QueryPolicy) -> String {
    format!("{FRAME_CLOCK}{}", request_frame_select_with_context(rows, identity, policy, ""))
}

pub(super) fn request_frame_select_with_context(
    rows: &str,
    identity: IdentityDetail,
    policy: QueryPolicy,
    context_columns: &str,
) -> String {
    let context = format!("{} AS request_page_server_read_capability,{context_columns}", page_server_reads::CAPABILITY);
    frame_select_with_context(rows, identity, policy, &context)
}

/// One request projection and decoder own generations, waits, application context and guarded SQL locators.
use culprit_mssql_knowledge::activity::REQUEST_COLUMNS;

pub(crate) fn request_columns(availability: Availability) -> String {
    format!(
        "{REQUEST_COLUMNS},{} AS request_page_server_read_availability,{} AS request_page_server_reads",
        page_server_reads::current_availability(availability),
        page_server_reads::column(availability, "r")
    )
}

pub(super) fn metadata(identity: IdentityDetail, availability: Availability) -> String {
    let rows = metadata_rows(availability, "", "");
    request_frame_query(&rows, identity, QueryPolicy::Activity)
}

pub(super) fn census_metadata(
    identity: IdentityDetail,
    availability: Availability,
    scope: &super::census_scope::CensusScope,
) -> String {
    super::idle_connections::query(identity, availability, scope)
}

pub(super) fn metadata_rows(availability: Availability, extra_columns: &str, extra_relation: &str) -> String {
    census_rows(availability, extra_columns, extra_relation, &super::census_scope::CensusScope::Database)
}

pub(super) fn census_rows(
    availability: Availability,
    extra_columns: &str,
    extra_relation: &str,
    scope: &super::census_scope::CensusScope,
) -> String {
    let columns = request_columns(availability);
    let scope_basis = if scope.is_database() {
        "CASE WHEN r.request_id IS NOT NULL THEN CASE WHEN r.database_id=DB_ID() THEN 1
   WHEN roles.blocks_database=1 THEN 4 ELSE 5 END
   WHEN tx.database_id=DB_ID() THEN 2 WHEN s.database_id=DB_ID() THEN 3
   WHEN roles.blocks_database=1 THEN 4 ELSE 5 END"
    } else {
        "6"
    };
    // Merge the grouped roles once. A correlated nested loop enumerates native requests again for each idle session.
    // The separate detail join keeps every in-scope MARS request and its native generation.
    let session_context = format!("{}{extra_columns}", super::session_context::COLUMNS);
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
   (observed.blocking_session_id,0,1,CASE WHEN observed.database_id=DB_ID() THEN 1 ELSE 0 END))
   actor(session_id,has_request,blocks_request,blocks_database)
  WHERE actor.session_id>0 GROUP BY actor.session_id
 ) roles ON roles.session_id=s.session_id
 LEFT JOIN sys.dm_exec_requests r ON r.session_id=s.session_id AND (@P2=0 OR r.database_id=DB_ID())
 LEFT JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id
 OUTER APPLY (
  SELECT TOP (1) st.transaction_id,at.transaction_begin_time AS transaction_start,dt.database_id
  FROM sys.dm_tran_session_transactions st
  JOIN sys.dm_tran_database_transactions dt ON dt.transaction_id=st.transaction_id AND (@P2=0 OR dt.database_id=DB_ID())
  JOIN sys.dm_tran_active_transactions at ON at.transaction_id=st.transaction_id
  WHERE st.session_id=s.session_id ORDER BY at.transaction_begin_time,st.transaction_id,dt.database_id
 ) tx{extra_relation}
 WHERE s.is_user_process=1 AND s.session_id<>@@SPID
  AND (@P2=0 OR r.request_id IS NOT NULL OR s.database_id=DB_ID() OR (s.open_transaction_count>0 AND tx.transaction_id IS NOT NULL)
   OR roles.blocks_database=1)
"#
    )
}

pub(super) use culprit_mssql_knowledge::activity::details;
