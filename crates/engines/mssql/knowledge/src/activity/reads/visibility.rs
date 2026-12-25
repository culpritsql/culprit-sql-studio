//! Positive native permission checks do not infer authority from an endpoint or login label.
use culprit_model::{Error, ErrorCode, i18n::Message, message};

/// The right that shows what belongs to the whole server: its workers, tasks, running plans and their tempdb pages.
pub fn missing_right() -> Message {
    message!("view.mssql_rights.server_state")
}

/// A refused read names the right that is missing.
pub fn refused(error: Error) -> Error {
    if error.code == ErrorCode::PermissionDenied { error.with_hint(missing_right()) } else { error }
}

/// Azure SQL Database asks for the role on the server only in elastic pools and on Basic, S0 and S1.
pub const SERVER_STATE: &str = r#"CASE WHEN CAST(SERVERPROPERTY('EngineEdition') AS int)=5 THEN
  CASE WHEN IS_SRVROLEMEMBER('##MS_ServerStateReader##')=1
    OR HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE')=1
    OR HAS_PERMS_BY_NAME(NULL,NULL,'CONTROL SERVER')=1 THEN 1
   WHEN NULLIF(CONVERT(nvarchar(32),DATABASEPROPERTYEX(DB_NAME(),'ServiceObjective')),'') IS NOT NULL
    AND CONVERT(nvarchar(32),DATABASEPROPERTYEX(DB_NAME(),'ServiceObjective')) NOT IN('Basic','S0','S1','ElasticPool','System')
    AND HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','VIEW DATABASE STATE')=1 THEN 1 ELSE 0 END
 WHEN CAST(PARSENAME(CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')),4) AS int)>=16
  THEN CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE')=1 THEN 1 ELSE 0 END
 ELSE CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE')=1 THEN 1 ELSE 0 END END"#;

/// Only these native instance views document the unfiltered request and connection population needed
/// to identify an idle session. Azure SQL Database's public request contract is connection-scoped;
/// neither an Azure role, service tier nor a successful permission call proves the stronger population.
pub fn connection_scope() -> &'static str {
    "CASE WHEN CAST(SERVERPROPERTY('EngineEdition') AS int) IN(2,3,4,8) AND CAST(PARSENAME(CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')),4) AS int)>=11 THEN CAST(1 AS bit) WHEN CAST(SERVERPROPERTY('EngineEdition') AS int)=5 THEN CAST(0 AS bit) ELSE CAST(NULL AS bit) END"
}

/// The unchanged task positive-admission expression is reused only inside a documented instance scope.
/// Native permission NULL is retained independently from a rejected or unknown population scope.
pub fn connections() -> String {
    format!(
        r#"CASE WHEN @idle_connection_scope=1 THEN
 CASE WHEN ({SERVER_STATE})=1 THEN CAST(1 AS bit)
 WHEN CAST(PARSENAME(CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')),4) AS int)>=16
  THEN CONVERT(bit,HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE'))
 ELSE CONVERT(bit,HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE')) END
 ELSE CAST(NULL AS bit) END"#
    )
}
